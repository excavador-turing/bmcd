// Copyright 2026 Oleg Tsarev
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

//! What a handler tells the audit middleware about the change it made.

/// The `value=` of the audit line, as `(key, value)` pairs. A handler puts
/// it in the request extensions when the request alone does not say what
/// changed. Never a secret: the pairs are written to the system log. The
/// middleware escapes each value.
#[derive(Clone, Debug)]
#[allow(dead_code)] // The audit middleware is the only reader.
pub struct AuditValue(pub Vec<(&'static str, String)>);
