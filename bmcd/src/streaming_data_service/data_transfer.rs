// Copyright 2023 Turing Machines
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
use crate::utils::Sha256StreamValidator;
use crate::Path;
use anyhow::Context;
use async_compression::tokio::bufread::XzDecoder;
use bytes::Bytes;
use futures::Stream;
use humansize::DECIMAL;
use nix::unistd::SysconfVar;
use reqwest::header::CONTENT_LENGTH;
use reqwest::Url;
use std::ffi::OsStr;
use std::io::Seek;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::Poll;
use std::{io::ErrorKind, path::PathBuf};
use tokio::fs::OpenOptions;
use tokio::io;
use tokio::io::AsyncBufRead;
use tokio::io::AsyncRead;
use tokio::io::BufReader;
use tokio::io::ReadBuf;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tokio_util::io::StreamReader;

#[derive(Debug)]
pub enum DataTransfer {
    Local {
        path: PathBuf,
        /// Checked as the file is read, like an upload's or a URL's.
        sha256: Option<bytes::Bytes>,
        /// Bytes taken from the file, before decompression.
        received: Arc<AtomicU64>,
    },
    Remote {
        file_name: PathBuf,
        size: u64,
        sha256: Option<bytes::Bytes>,
        sender: Option<mpsc::Sender<bytes::Bytes>>,
        receiver: Option<mpsc::Receiver<bytes::Bytes>>,
        /// Bytes taken from the upload, before decompression.
        received: Arc<AtomicU64>,
    },
    Url {
        file_name: PathBuf,
        sha256: Option<bytes::Bytes>,
        response: Option<reqwest::Response>,
        /// Bytes taken from the response, before decompression.
        received: Arc<AtomicU64>,
    },
}

impl DataTransfer {
    pub fn local(path: PathBuf, sha256: Option<bytes::Bytes>) -> Self {
        Self::Local {
            path,
            sha256,
            received: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn remote(
        file_name: PathBuf,
        size: u64,
        buffer_size: usize,
        sha256: Option<bytes::Bytes>,
    ) -> Self {
        let (sender, receiver) = mpsc::channel(buffer_size);

        Self::Remote {
            file_name,
            size,
            sha256,
            sender: Some(sender),
            receiver: Some(receiver),
            received: Arc::new(AtomicU64::new(0)),
        }
    }

    pub async fn url(url: Url, sha256: Option<bytes::Bytes>) -> anyhow::Result<Self> {
        let file_name = url
            .path_segments()
            .and_then(|mut seg| seg.next_back())
            .or_else(|| url.host_str())
            .unwrap_or("http_file")
            .into();
        Ok(Self::Url {
            file_name,
            sha256,
            response: Some(reqwest::get(url).await.context("http file request error")?),
            received: Arc::new(AtomicU64::new(0)),
        })
    }
}

impl DataTransfer {
    pub fn file_name(&self) -> anyhow::Result<&OsStr> {
        match self {
            DataTransfer::Local { path, .. } => Ok(path
                .file_name()
                .ok_or(std::io::Error::from(ErrorKind::InvalidInput))?),
            DataTransfer::Remote { file_name, .. } => Ok(file_name.as_os_str()),
            DataTransfer::Url { file_name, .. } => Ok(file_name.as_os_str()),
        }
    }

    /// Bytes taken from the source so far, before an `.xz` image is expanded.
    ///
    /// The declared length counts these bytes. The number written after
    /// decompression is a different quantity.
    pub fn received(&self) -> u64 {
        let received = match self {
            DataTransfer::Local { received, .. }
            | DataTransfer::Remote { received, .. }
            | DataTransfer::Url { received, .. } => received,
        };
        received.load(Ordering::Relaxed)
    }

    pub fn size(&self) -> anyhow::Result<u64> {
        match self {
            DataTransfer::Local { path, .. } => {
                let mut file = std::fs::OpenOptions::new()
                    .read(true)
                    .open(path)
                    .with_context(|| path.to_string_lossy().to_string())?;
                file.seek(std::io::SeekFrom::End(0)).context("seek error")
            }
            DataTransfer::Remote { size, .. } => Ok(*size),
            DataTransfer::Url { response, .. } => response
                .as_ref()
                .expect("response taken")
                .headers()
                .get(CONTENT_LENGTH)
                .context("no content-length field in http response")
                .and_then(|length| length.to_str().context("content-length parse error"))
                .and_then(|str| {
                    str.parse::<u64>()
                        .with_context(|| format!("cannot parse {str} to u64"))
                }),
        }
    }

    /// The room to ask for before the image is written.
    ///
    /// For an `.xz` image [`size`](Self::size) counts the compressed bytes,
    /// and what is written is larger. By how much is not known until the
    /// whole image has arrived, so [`XZ_EXPANSION`] is assumed.
    pub fn staged_size(&self) -> anyhow::Result<u64> {
        let size = self.size()?;
        Ok(if is_xz(Path::new(self.file_name()?)) {
            size.saturating_mul(XZ_EXPANSION)
        } else {
            size
        })
    }

    pub async fn reader(&mut self) -> anyhow::Result<impl AsyncRead + Sync + Send + Unpin> {
        match self {
            DataTransfer::Local {
                path,
                sha256,
                received,
            } => {
                let file = OpenOptions::new()
                    .read(true)
                    .open(&path)
                    .await
                    .with_context(|| path.to_string_lossy().to_string())?;
                let file = CountingReader {
                    inner: file,
                    received: Arc::clone(received),
                };

                match sha256 {
                    // Same validator as an upload or a URL, over the file's
                    // bytes as stored (before any decompression).
                    Some(_) => Ok(build_reader_object(
                        path,
                        sha256.clone(),
                        tokio_util::io::ReaderStream::new(file),
                    )),
                    None => Ok(with_decompression_support(path, BufReader::new(file))),
                }
            }
            DataTransfer::Remote {
                file_name,
                sha256,
                receiver,
                received,
                ..
            } => {
                let received = Arc::clone(received);
                let receiver_stream = ReceiverStream::new(
                    receiver.take().expect("cannot take reader twice"),
                )
                .map(move |chunk| {
                    received.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    Ok::<bytes::Bytes, io::Error>(chunk)
                });
                Ok(build_reader_object(
                    file_name,
                    sha256.clone(),
                    receiver_stream,
                ))
            }
            DataTransfer::Url {
                file_name,
                sha256,
                response,
                received,
            } => {
                let received = Arc::clone(received);
                let bytes_stream =
                    response
                        .take()
                        .expect("request taken")
                        .bytes_stream()
                        .map(move |res| {
                            let res = res.map_err(std::io::Error::other);
                            if let Ok(bytes) = &res {
                                received.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                            }
                            res
                        });

                Ok(build_reader_object(file_name, sha256.clone(), bytes_stream))
            }
        }
    }

    pub fn sender_half(&mut self) -> Option<mpsc::Sender<Bytes>> {
        if let Self::Remote { sender, .. } = self {
            return sender.take();
        }
        None
    }
}

/// Counts bytes as they leave the source, before decompression.
struct CountingReader<R> {
    inner: R,
    received: Arc<AtomicU64>,
}

impl<R: AsyncRead + Unpin> AsyncRead for CountingReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let n = buf.filled().len().saturating_sub(before);
            this.received.fetch_add(n as u64, Ordering::Relaxed);
        }
        result
    }
}

fn build_reader_object(
    file_name: &Path,
    sha256: Option<bytes::Bytes>,
    reader: impl Stream<Item = io::Result<bytes::Bytes>> + 'static + Send + Sync + Unpin,
) -> Box<dyn AsyncRead + Send + Sync + Unpin> {
    if let Some(sha) = sha256 {
        tracing::info!(
            "crc validator enabled. expects sha256: {}",
            hex::encode(&sha)
        );

        with_decompression_support(
            file_name,
            StreamReader::new(Sha256StreamValidator::new(reader, sha)),
        )
    } else {
        with_decompression_support(file_name, StreamReader::new(reader))
    }
}

/// How many times larger than its `.xz` an image is taken to be. A firmware
/// image is compressed already: v2.68.0-rc.2 is 1.6 times its `.xz`. On the high
/// side: a refusal costs a retry with the uncompressed image, while a wrong
/// yes can fill the disk, or the memory until the daemon is killed.
const XZ_EXPANSION: u64 = 2;

/// Whether an image of this name is expanded as it is read.
fn is_xz(file: &Path) -> bool {
    file.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("xz"))
}

fn with_decompression_support(
    file: &Path,
    reader: impl AsyncBufRead + 'static + Send + Sync + Unpin,
) -> Box<dyn AsyncRead + Send + Sync + Unpin> {
    if is_xz(file) {
        let mem_limit = available_memory().unwrap_or(50 * 1024 * 1024);
        tracing::info!(
            "enabled xz decoder with mem-limit of {}",
            humansize::format_size(mem_limit, DECIMAL),
        );

        let mut decoder = XzDecoder::with_mem_limit(reader, mem_limit);
        // Multiple_members lets the decoder continue instead of stopping after
        // decoding the first image. This extra read makes sure the data stream
        // gets exhausted. Hence triggering the sha256 validation.
        decoder.multiple_members(true);
        Box::new(decoder) as Box<dyn AsyncRead + Sync + Send + Unpin>
    } else {
        Box::new(reader) as Box<dyn AsyncRead + Sync + Send + Unpin>
    }
}

fn available_memory() -> io::Result<u64> {
    let physical_pages = nix::unistd::sysconf(SysconfVar::_AVPHYS_PAGES)?;
    let page_size = nix::unistd::sysconf(SysconfVar::PAGE_SIZE)?;
    Ok(physical_pages
        .and_then(|pages| page_size.map(|size| size as u64 * pages as u64))
        .unwrap_or(u64::MAX))
}
