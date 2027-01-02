# Changelog

The BMC daemon, as built by this fork. Upstream's own history is in the git
log; this file starts where the fork diverges, at 2.3.7.

The daemon ships to a board inside a firmware release, pinned by commit, so a
version here only reaches hardware once `BMC-Firmware` bumps that pin.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- **A `stubbed` build can present one of the four board revisions.**
  `--board-revision` or `BMCD_BOARD_REVISION` chooses `v2.4`, `v2.5`,
  `v2.5.1` or `v2.5.2`; the default is `v2.5`. `about` reports that string.
  USB, latching, cooling and thermal follow the split the daemon already
  makes between v2.4 and later boards. A stubbed process that finds a
  Turing Pi device tree refuses to start. So does one started as root, except
  in a container that sets `BMCD_STUB_CONTAINER=1`: passwords and SSH keys are
  not simulated. The simulated board is kept in `/run/bmcd-sim`, or in the
  directory `BMCD_SIM_ROOT` names. That directory is refused unless it is
  empty or already holds the marker bmcd writes there.
- **A stubbed container serves the API without a board.**
  `Dockerfile.stubbed` builds bmcd with `--features stubbed` and starts it
  the way the board does, through the real `S94bmcd` and certificate
  generator from BMC-Firmware. The first start sets `root`'s password;
  `BMCD_FACTORY_PASSWORD=1` starts on the factory password. The entrypoint
  refuses to start unless `BMCD_STUB_CONTAINER=1`. This is not a board and
  not `bmcd-api-mock`. CI checks that `stubbed/firmware-ref` is on `hive`
  and that each walk actually ran.
- **The stubbed container has consoles, a network, TLS and restarts.** A node
  answers on its console while it has power. Switch, QoS, address and host name
  can be changed, tried and confirmed without touching the container's own
  network. Deleting a certificate runs the board's generator, a reload the
  board's `S94bmcd restart`. Through a reboot the nodes stay on from v2.5; on
  v2.4 they lose their power and are switched on again. Health and the switch
  metrics share a simulated uptime that a reload does not reset.
- **The stubbed container has flash, a microSD card and firmware.** A version
  from a fixed list, or an image of your own, can be staged and taken back. A
  reboot starts it, and the board's own `S99postupdate` keeps it or goes back.
  A node can be flashed, and `BMCD_STORAGE_FAILED=1` starts a board whose
  storage needs the repair. Nothing is fetched from a network. Ordering of
  versions is the board's own `tpi-selfupdate`.
- **CI walks the stubbed container's API as each of the four board revisions**,
  then from a factory start, through a storage repair, and with a CA and a
  collector beside it (`stubbed/compose.yaml`). Together the walks call every
  operation of the API description. CI checks that each of those walks ran.

## [2.62.1] — 2027-01-01

### Fixed

- **A change made just before the daemon stops is kept.** Node power, USB mode,
  fan steps and node information are written three seconds after the last
  change, and a restart or reboot within that time lost them: on a v2.4, a node
  that had just been switched on could stay off after the reboot. The daemon now
  writes them when it is told to stop. It waits at most three seconds for that,
  so a write that hangs does not keep it from stopping, and a daemon that starts
  waits as long for the one before it, so a restart of `bmcd` alone keeps the
  change too. Found and fixed by
  [@danste22](https://github.com/danste22). Thank you!
- **The line with the version of the daemon is also sent over OpenTelemetry.** It
  was logged before the sender had started, so the first line at every start
  was missing there. The system log always had it.

## [2.62.0] — 2027-01-01

### Added

- **Path forms for uart, USB node 1, transfer, flash and a firmware image**,
  and the API description now includes login and upload. The query forms stay.
  `GET` and `POST /api/bmc/uart`, `GET /api/bmc/usb/node1`, `GET /api/bmc/transfer`,
  `POST /api/bmc/flash` and `POST /api/bmc/firmware/image` reach the same
  handlers as `?opt=&type=`. Like every other path they take a form or a JSON
  body and refuse with `application/problem+json`. Found and written by
  [@danste22](https://github.com/danste22).

### Changed

- **The login answer says what it is**: `Content-Type: application/json` for
  the token and `text/plain` for a refusal. There was no `Content-Type`, and a
  client that checks it did not read the token. A request refused before it
  reaches a handler (401, or 403 from another site) says `text/plain` too, and
  so does one whose body is too large (413) or does not arrive (408). The
  bodies are unchanged. Found and written by [@danste22](https://github.com/danste22).
- **The API description says what every operation answers.** The network,
  address, QoS, MAC table, port counter, configuration, firmware and client CA
  answers have a schema, and an operation that sends no data says so.
  `GET /access` names the scheme of a session `bearer`, as the daemon does. The
  answers themselves are unchanged. Found and written by
  [@danste22](https://github.com/danste22).
- **The API description marks the fields a handler already requires**, and
  gives numbers and flags their type. `POST /config` and
  `POST /firmware/sources` take the document types. Found and written by
  [@danste22](https://github.com/danste22).
- **A flash or firmware transfer on `POST /api/bmc` answers `{"handle": N}` as
  `application/json`**, not as `text/plain`. The body is unchanged. Found and written by
  [@danste22](https://github.com/danste22).
- **Firmware `kind` is a string enum** (`github`, `http`, `local`) in the API
  description, and QoS ports share one `QosPort` schema, so a generated client
  does not get a `oneOf` of three constants or a duplicated port object.
  Found and written by
  [@danste22](https://github.com/danste22).
- **The API description marks every field an answer always sends as required**,
  also one that can be `null`, such as the counters of a switch port. A
  generated client took those for fields that can be missing. Types that a
  request uses too, such as the switch document, keep their optional fields, so
  a request still needs no more than before. The answers themselves are
  unchanged.
  Found and written by [@danste22](https://github.com/danste22).

### Fixed

- **`POST /api/bmc/firmware/sources` takes the document `GET` answers.** A JSON
  body with the sources list was refused with 400; only the list wrapped as
  text in a `sources` field worked, and it still does. Found and written by
  [@danste22](https://github.com/danste22).

## [2.61.1] — 2026-12-31

### Fixed

- **`node` values that used to wrap to another slot are refused**, and so are
  USB `mode` 3 and 7, which used to panic. `node` is 0 to 3. `256` is not node
  1. USB `mode` is 0, 1 or 2 (USB-A) or 4, 5 or 6 (BMC). Reported by
  [@danste22](https://github.com/danste22).
- **The API description says `node` is 0 to 3**, matching the daemon, and lists
  every USB `mode` and the cooling `mode`. A client that followed the old "1-4"
  text acted on the next node. Reported by
  [@danste22](https://github.com/danste22).

## [2.61.0] — 2026-12-30

### Added

- **Every state-changing API call writes one audit line**, naming the
  action, the value when it is on the allowlist, the user, the peer and
  the result. Login and logout are included. Power, reset and USB name
  the node and the new setting in both the legacy form and the path
  form. A password, a certificate, a client CA, a backup and a config
  import never log a value. The factory-password gate is logged once
  per boot. Failed reads write one error line. Front-panel power and
  reset, an automatic revert of an unconfirmed change, and opening or
  closing a serial console are audited too. So are the ACME changes, with
  the directory URL and the names that were asked for.
- **A name typed at a failed login is escaped once.** A space was written
  as `\\s`, so `ro ot` appeared as `user=ro\\sot` instead of `user=ro\sot`.
- **You can point the board at a collector** through `GET` and `PUT /api/bmc/syslog`:
  `enable`, `host`, `port` and `protocol` (`udp` or `tcp`). The defaults are
  port 514 and UDP. The host is a hostname, an IPv4 address or `[IPv6]`;
  anything else is refused, because it is written into a config file.
  `enable` true needs a host. Turning it off keeps the last host, port and
  protocol. Settings live in `/etc/bmcd/syslog.json`; rsyslog reads
  `/etc/rsyslog.d/50-collector.conf`. The forwarding action queues in memory,
  capped, and retries without limit: after 10 seconds, then less often, but at
  least once a minute. Nothing is written to NAND. The file is
  checked with `rsyslogd -N1` before it is used; a file rsyslog refuses is
  put back. The answer is sent first, and rsyslog is restarted about one
  second later. A `-R` set by hand in `/etc/default/syslogd` is imported as
  UDP the first time the settings are read, if `syslog.json` is absent, and
  that file is left untouched. The firmware drop-in from that `-R` is then
  removed, so the board does not forward twice. After a hostname change,
  rsyslog is restarted so later lines carry the new name. There is no
  legacy form. Change the factory password first. Traffic to the collector
  is plaintext, for UDP and TCP. A full queue drops rather than stalling
  local logging. A change names `enable`, the host, the port and the
  protocol on the audit line. Importing a saved configuration applies the
  collector and writes that same line with the user and the address, but only
  when the collector changed. rsyslog is then restarted one second later too.
  The queue holds 10000 lines. Forwarded lines use RFC 5424, so they carry
  the year and the time zone.

### Changed

- **bmcd writes every log line to the system log**, not only audit lines.
  The hourly files in `/tmp` are gone. Audit lines keep authpriv; other
  lines use local0. Debug and trace stay on stdout. A missing `/dev/log`
  is not an error. A full socket drops the line rather than stalling the
  daemon, and the next line that arrives names how many were dropped.
- **Audit lines ignore `log.directive`.** A `warn` directive used to drop
  audit info. Audit still goes to the system log at info, as it did on hive.

### Fixed

- **A caller without a login cannot fill the log with `type=uart`.** A
  refusal is joined with the others before anything else, and the node in
  the key is one of the four or `other`.
- **A `POST` that only reads writes no audit line**: `/serial/status`, which
  the web page asks for every few seconds, and the two `validate` calls.
- **The count of a burst is written when the burst is over**, not at the next
  request.
- **A user name from a proxy cannot add fields to a line.** Every field is
  escaped in one place.
- **One line for one change.** The separate lines for a password, a client CA
  and a removed certificate are gone, and so is the warning for each request
  that the factory-password gate refuses. The line for an installed
  certificate stays, because it names the subject and the expiry date.
- **A refused cross-site or percent-encoded request is a debug message**
  beside its audit line, which is joined.
- **A fan change names the fan and the speed.**
- **The audit middleware caps a body before login.** A request with no
  `Content-Length` can no longer fill RAM. `action` and `path` are escaped.
  Refusals collapse with the action in the key. An added SSH key logs its
  fingerprint, never the key. One `Audit` is shared by both workers.
  A refused serial websocket handshake is logged.
- **A body before login has the login limits.** A login body over 4 KiB
  is 413. Every buffered body that does not finish in 5 seconds is 408.
  A caller without a password can no longer hold memory by stopping in
  the middle of a request.
- **Requests without a login cannot fill the memory with their bodies.** At most
  16 bodies are read for the audit line at the same time, which is 1 MiB. With
  more than that, a request goes on as before, and only the value is missing on
  its line.
- **A cut request still writes the audit line.** The handler and the
  line run in a task of their own, so a client that leaves in the middle
  of a change still leaves the line.
- **Unknown refusal actions collapse as `other`.** A made-up `type=` no
  longer writes its own line. A full collapse list writes the dropped
  count first. A body that is too large, or that breaks off, leaves an
  audit line. A collector change names `enable` with the host, port and
  protocol.
- **The collector check creates rsyslog's work directories.** `/run` is a
  tmpfs, so `/run/rsyslog` is gone after every boot until something creates
  it. `rsyslogd -N1` refuses a missing work directory, and that refusal was
  reported as a bad collector file. `GET` and `PUT /api/bmc/syslog` then
  answered 400, and the interface hid the Collector card. The check now
  creates `/run/rsyslog` before it runs.
- **A backup with no collector leaves the target collector alone.** Export
  omits `syslog` when the host is empty, as it already omits an empty NTP
  list.
- **A refused hand-set `-R` no longer locks the collector API.** `GET` and
  `PUT` use the defaults, and a later `PUT` can set a collector. The old
  defaults file is left as it is.
- **A cut collector change still restarts rsyslog.** The restart is armed
  as soon as the settings are stored.

### Dependencies

- `symlink` 0.1.0, removed
- `tracing-appender` 0.2.5, removed

## [2.60.0] — 2026-12-29

### Added

- **The BMC can send its logs to an OpenTelemetry collector, or to
  VictoriaLogs directly**, over OTLP/HTTP. It sends the daemon's own log lines
  and the kernel's messages. It is off until you turn it on:
  `PUT /api/bmc/otlp` with `"enabled": true` and the full URL (`endpoint`), for
  example `http://collector.example.com:4318/v1/logs` or
  `http://logs.example.com:9428/insert/opentelemetry/v1/logs`.
  `POST /api/bmc/otlp/test` sends one test record and tells you the outcome.
  - You can give a CA certificate and request headers, for example
    `Authorization`. The board never shows the header values again, and a
    settings backup leaves them out.
  - When the server does not answer, the board tries again about once a minute.
    Records wait in a small queue in memory. When the server is away for long,
    the oldest are dropped and counted; audit lines are dropped last.
  - Put secrets in the headers, not in the URL: the URL is shown and is part of
    a settings backup.

  For the idea
  [BMC-Firmware#22](https://github.com/excavador-turing/BMC-Firmware/discussions/22).
- **You can add an ECDSA 384 SSH key** (`ecdsa-sha2-nistp384`). Such a key logs
  in only on a firmware whose SSH server accepts it too. ECDSA 521 keys are
  still not accepted.

## [2.59.1] — 2026-12-28

### Fixed

- **The BMC asks for its DHCP lease only after the VLANs are set.** With a
  switch layout that uses VLANs, the lease request could go out while every
  port was still in one bridge, so a DHCP server on the wrong VLAN could
  answer. The BMC was then unreachable until the lease ran out, and a firmware
  update could roll back. If a VLAN setting fails at boot, VLAN filtering stays
  off and the BMC keeps an address, as before.
  Reported, with the cause, by mdella ([@mdella](https://github.com/mdella),
  [BMC-Firmware#312](https://github.com/excavador-turing/BMC-Firmware/issues/312)).
  Thank you.
  - bmcd rewrites the `/etc/network/interfaces` it wrote earlier when it
    starts, and the new `bmcd --rewrite-interfaces` moves the VLAN lines before
    the network starts. A firmware that runs that at boot also covers the first
    boot after an update. A file written by hand is never touched.

## [2.59.0] — 2026-12-28

### Fixed

- **A failed login answers 401, not 403.** Wrong credentials on
  `POST /api/bmc/authenticate` are 401 with `WWW-Authenticate: Bearer`,
  including from a browser, so the browser does not put up a password
  popup. A login body that cannot be read or parsed is 400 with a fixed
  text. 403 stays for the factory-password gate and for a cross-site
  refusal. A ban is still 429.
  By danste22 ([@danste22](https://github.com/danste22),
  [#146](https://github.com/excavador-turing/bmcd/pull/146)). Thank you.
  - A script that looks for 403 after a failed login must now accept 401, and
    400 for a body that the board cannot read.
  - `tpi` 3.4.0 and older prints "Unexpected status code 401" when the password
    is wrong. Newer versions print the reason.
- The examples in the API reference and in the tests use neutral names and
  addresses.

## [2.58.0] — 2026-12-27

### Added

- **Switch diagnostics and port controls.** The API reports a minute of
  traffic per port and learned MAC addresses by VLAN. Earlier traffic stays
  visible across link changes and counter resets. Link speeds use
  the existing switch confirmation window. Failed boot speed overrides are
  removed from saved settings. LACP errors explain how to supply matching
  uplink speeds. On supported boards, `second_uplink: active-backup` selects
  hardware failover with ge0 preferred at startup.
  Supported boards can also try and confirm rate limits and priorities.
  Uplink limits below 10 Mbit/s require an explicit API acknowledgement.
  The API reference explains how rate limiting can trigger pause frames,
  especially with sustained UDP traffic and a large rate mismatch.
  By BolverBlitz ([@BolverBlitz](https://github.com/BolverBlitz),
  [#139](https://github.com/excavador-turing/bmcd/pull/139)). Thank you.
- When the daemon restarts during a switch trial, `last_revert` now says that
  the trial was put back. Before, the board went back without a word.

## [2.57.0] — 2026-12-26

### Added

- **The BMC can get its HTTPS certificate from your own certificate authority
  and renew it by itself**, using ACME (step-ca and OpenBao speak it, for
  example). It is off until you turn it on:
  `PUT /api/bmc/tls/acme` with the CA's directory address (`directory_url`),
  its root certificate in PEM (`ca_bundle`), the names to ask for (`names`,
  DNS names or IP addresses; leave it empty for the board's host name) and,
  if your CA wants it, `eab` (`key_id` and `hmac_key`). `GET` shows the
  settings and how the last attempt went, `DELETE` turns it off and keeps the
  certificate that is in use, and `POST /api/bmc/tls/acme/renew` asks for a
  new one now.
  - The CA checks the names over port 80, so it must be able to reach the BMC
    there and `redirect_http` must be on.
  - The private key stays the same across renewals, so a tool that pinned the
    public key keeps working. A renewal does not restart the daemon or close
    open connections.
  - A certificate you installed yourself is not replaced unless you send
    `replace_installed: true`. While ACME is on, `PUT` and `DELETE` on
    `/api/bmc/tls/certificate` answer 409: turn ACME off first.
  - Only the CA certificates you give are trusted when talking to the CA. The
    BMC waits until its clock is set before it asks.
  - The EAB key and the account key are not shown by the API and are not part
    of a backup.
  - Change the factory password first. The metrics `bmcd_acme_enabled`,
    `bmcd_acme_last_success_timestamp_seconds` and `bmcd_acme_failures_total`
    show how it is going. There is no web page and no `tpi` command for this
    yet.

### Fixed

- **A certificate that the daemon cannot serve is now refused.** One with a
  signature or a key that OpenSSL finds too weak (SHA-1, for example), in the
  certificate or in its chain, was stored by
  `PUT /api/bmc/tls/certificate`. After that every HTTPS connection failed and
  the daemon did not start again.
- **A compressed image you save to the SD card now shows up in the card's
  list.** Saving `X.tpu.xz` wrote the unpacked image but kept the `.xz` name,
  so the list did not show it. It is now saved as `X.tpu`, and replaces a file
  of that name. `.XZ` in capitals is now unpacked too, also when a compute
  module is flashed.
- **The room for a compressed firmware image is no longer underestimated.**
  The check used the size of the `.xz` file, not of what is unpacked from it,
  so the disk or the memory could run out halfway. An `.xz` image is now
  assumed to need twice its size. If it is refused for lack of room, use the
  unpacked `.tpu`.

### Dependencies

- `instant-acme` 0.9.0, new

## [2.56.0] — 2026-12-25

### Added

- **You can list, add and remove the BMC's SSH keys through the API**, at
  `/api/bmc/access/ssh-keys`: `GET` lists them, `POST` adds one
  (`{"key": "ssh-ed25519 AAAA... me@laptop"}`), `DELETE` removes one
  (`{"fingerprint": "SHA256:..."}`, as `ssh-keygen -lf` prints it). These keys
  log in as `root`. Ed25519, RSA, ECDSA 256 and the two security key types are
  accepted. What you wrote in the file by hand stays as it is. Change the
  factory password first. There is no web page and no `tpi` command for this
  yet.

## [2.55.1] — 2026-12-25

### Fixed

- **A firmware upload no longer fills the memory until the daemon is killed.**
  This mattered on a board with no SD card and too little room on the overlay,
  such as a v2.4 board: the image was staged in the RAM disk even when the
  memory for it was not there, and nothing restarted the daemon. The RAM disk
  is now used only if the image and 16 MiB more are available. When no place
  can take the image, the request is refused with 507 before the image is
  sent, and says to restart the BMC or insert an SD card. This covers
  installing an upload, a URL or a file, not `tpi install` by version.

## [2.55.0] — 2026-12-24

Thank you, Ayuei ([@Ayuei](https://github.com/Ayuei)), for the
flashing of a CM5 ([#69](https://github.com/excavador-turing/bmcd/pull/69)) and
the fix to the restart of the daemon on a v2.4 board
([#67](https://github.com/excavador-turing/bmcd/pull/67)). Thank you, adberger
([@adberger](https://github.com/adberger)), for testing both on a v2.4 board,
for the pinned payload build, and for
[#136](https://github.com/excavador-turing/bmcd/pull/136).

### Added

- **A CM5 can be flashed.** A module whose ROM answers as `0a5c:2712` (BCM2712)
  used to time out with "the module's USB boot device ... did not appear":
  only the BCM2711's `0a5c:2711` was recognised, and `rustpiboot` knows no
  BCM2712. The new `rpiboot-2712` backend speaks Raspberry Pi's `usbboot`
  protocol itself: `bootcode5.bin` to the ROM, then a file server that looks up
  what the bootloader asks for instead of answering with one embedded file.
  The module boots a ramdisk that exports its eMMC as USB mass storage, which
  is found as SCSI vendor `mmcblk0` on the node's port. Flashing and
  `advanced msd` both work this way. The module is followed through each
  re-enumeration by its port chain, never by bus or by "the first BCM2712".
- **`tools/cm5-payload`** builds and installs what a CM5 boots, from
  Raspberry Pi's `usbboot` at a pinned commit, checked by sha256, with a
  ramdisk of Debian's static busybox rebuilt around a small `init`. It is
  about 12 MB, too much for the firmware image, so it lives on the overlay at
  `/mnt/overlay/rpiboot-2712`. Without it a CM5 flash fails naming the missing
  files; a CM4 needs none of it. Verified on a v2.4 board: two CM5s flashed,
  eMMC exposed 14 s after power-on.
  adberger ([@adberger](https://github.com/adberger)) repeated it on another
  v2.4 board, where the payload also outlived a firmware update. Not tested: a
  v2.5 board, a CM5 Lite, and a module with secure boot, which is not supported.

### Changed

- **The boot device timeout names `0a5c:2712`** alongside the Rockchip and
  BCM2711 IDs.

### Fixed

- **Restarting the daemon on a v2.4 board no longer power-cycles every node.**
  A v2.4 board has no latch to read back, so the daemon requested the four
  enable lines at 0, which cut the power of every running node, then read them
  as all off, took that for a cold boot and switched the persisted nodes back
  on. It now requests the lines at what the kernel's node power devices
  (`/sys/bus/platform/devices/nodeN-power/state`) were last set to: the state
  the previous daemon left. This is the v2.4 half of #58, which did the same
  for latching boards from the latch shadow. If a device cannot be read, the
  daemon logs an error and requests the lines at 0 as before, which cuts the
  power of running nodes. With the firmware's kexec reboot a node also keeps
  running through a reboot of the BMC, an update included: tested on a v2.4
  board with one CM5. A reset through U-Boot still powers the modules down
  there; the persisted state is then restored as before.

## [2.54.0] — 2026-12-24

### Changed

- **Temperature and cooling reads go through one sysfs reader and one thermal
  walk.** Metrics, firmware volumes, NAND accounting and the fan control used
  to each open `/sys` themselves. They now use `app/sysfs` and, for zones and
  trip points, `app/thermal_info`. The numbers on `/metrics`, `/thermal` and
  the fan control stay the same.
- **The address document renders the bridge through the same function as the
  file the board writes.** `AddressDocument::render` calls `render_with` with
  the flat preset and the bond executor off, so the br0 stanza is not written
  twice. That call emits no `post-up` lines. A stock DHCP file still matches
  on significant lines. The bytes written at confirm are unchanged.
- **Switch and address share one confirm-window state machine.** Apply,
  confirm, revert and the timer live in `app/change_window.rs`. The address
  still counts from the apply. The switch still waits until its uplink
  forwards, and still gives up at the start ceiling. A successful switch
  confirm now clears the previous revert record, which an address confirm
  already did. An actor the request does not name is logged as
  `unattributed` on the address handlers as well as the switch. The token
  generator and the significant-line comparison of an interfaces file are
  each one function.
- **`tpi-selfupdate` and `osunstage` are run from one place.** The catalog,
  the update check, the install path and unstage share `app/selfupdate.rs`.
  The catalog still gives up at its deadline and still reads the exit status
  before stdout. The update check still trusts a `{` line before the exit
  status. The sentences and status codes a caller returns are unchanged.
- **The firmware version, the kernel release, the EEPROM identity and the live
  hostname are read in `app`.** About, system information, the catalog, the
  upgrade worker, metrics and a settings export ask `app/bmc_info` and
  `app/hostname`. The persisted hostname file is `hostname::HOSTNAME_FILE`.
  About still drops only a trailing NUL or newline. The hostname endpoint
  and a settings export still trim whitespace and leave a trailing NUL.
  The strings on `/api/bmc` stay the same.
- **The constant-time compare, the 64-character token, an X.509 name and a
  document refusal each exist once.** Login and the local token share
  `authentication/secret`. Access and TLS share `api/x509_name`. A switch
  refusal and an address refusal are `app/refusal::Refusal`. The bytes of a
  token, a compare and a refusal are unchanged.

### Fixed

- **People behind one address no longer sign each other out.** A ban of an
  address refused every session from it as well, and a page using a session
  cleared the count of wrong passwords from the same address. An open session
  now works during a ban, and only a correct password clears a count. A wrong
  current password from a person behind a gateway counts against that person,
  not against the gateway's address.
- **A burst of logins no longer takes the CPU.** Every login ran its password
  hash at once. Now one runs at a time and the others wait, at most eight for
  one address; one more is a 429 that says to try again in a second. A check
  that waited is not run if its address has been banned in the meantime.
- **A settings backup finds SSH keys behind more links.** A `.ssh` link is now
  followed the way the board follows it: through a link in the middle of its
  path, and with more `..` than there are directories. The file that an `id_*`
  link in a `.ssh` directory points at is left out too, whatever its name.
- **A login that is under way ends with a password change.** A login checking
  the old password while it was being changed still got a session. The stored
  hash is now compared again before the session is made, also for Basic.
- **Changing your own password does not forgive misses against another
  account.** It cleared the caller's whole count, so somebody signed in could
  guess another account's password without ever being banned. Now only the
  misses against the changed account are forgotten.
- **Guessing from many addresses no longer keeps you out.** Twenty wrong
  passwords, from any addresses, made every address without a recent login wait
  a minute, and somebody could renew that for as long as they liked. Such
  addresses are now slowed down instead: 20 password checks at once, and then
  one every three seconds for all of them together. The networks take turns and
  so do the addresses in a network, so a login with the right password gets in,
  after a minute at the most once it is in line. At most 20 checks wait; one
  more is a 429 with `Retry-After`. Sessions and addresses that logged in
  within a day are not slowed, and the ban of a single address is as before.
- **A login forgives only the misses against the same account.** It cleared
  every miss of its address, so somebody with an account could guess another
  one from there without ever being banned. A miss with a mistyped user name
  now stays on the count too, for a day after the last miss.

### Security

- **actix-files 0.7.10**, the library that serves the web interface. It had two
  notices: files next to the daemon could be read when the folder of the pages
  is missing, and hidden files on Windows. The image always has that folder, so
  no board is known to be affected. An empty `www:` in the configuration now
  means the pages of the image.

### Dependencies

- `actix-files` 0.6.10 to 0.7.10
- `v_escape-base` 0.1.0, new
- `v_htmlescape` 0.15.8 to 0.17.0
- `winapi-util` 0.1.11, new

## [2.53.0] — 2026-12-24

Most of this release is the work of Daniel Steinhauf
([@danste22](https://github.com/danste22)), who reported the defects and sent
the fixes: #103, #111 to #120, and #127. Thank you.

Thank you, Mike Nason ([@nason](https://github.com/nason)), for tracing the NAND
reads of an idle board to a metrics scrape, with measurements
([BMC-Firmware#244](https://github.com/excavador-turing/BMC-Firmware/issues/244)).

Thank you, Ayuei ([@Ayuei](https://github.com/Ayuei)), for the measurements on
CM5 modules and the change that came out of them
([#68](https://github.com/excavador-turing/bmcd/pull/68)).

### Changed

- **A node is kept off for five seconds before it is powered on again.** A
  running CM5 rides through a cut of about a tenth of a second and then does
  not start: one that was on when a flash began never answered in its ROM
  ("did not appear"), and CM5s halted with `poweroff` stayed dark when the
  daemon switched them off and on. Off for five seconds, each booted. A reset,
  and the switch-off and switch-on around a flash, now wait five seconds
  (`POWER_OFF_SETTLE`, one second before) without holding the power lock, so a
  power request is not delayed by them. The power controller also enforces the
  same minimum: a node switched on sooner than that after it was switched off
  waits out the rest first, and that wait does hold the power lock. It only
  follows a real switch from on to off, so a node that is already off is
  flashed or powered on at once. Whether one second was already enough for a
  CM5 was not established, and a CM4 does not mind the wait.
- **The daemon rewrites a stock `/etc/network/interfaces` once, at its first
  start.** The line `pre-up /etc/network/nfs_check` is no longer written, and it
  is removed from the image's own file and from a file this daemon wrote. The
  rewritten file is the same DHCP or static address, with the daemon's marker
  on top. A hand-written file is left as it is, even when it contains the line.
  The line never did anything here: the script it calls only skips an interface
  that carries an NFS mount, and this firmware has no NFS client. A stock file
  that still has the line counts as the image's own, so replacing it does not
  ask for the hand-written opt-in.
- **The switch skips its boot apply when the settings layer is temporary.**
  It used to look for the word `safemode` on the kernel command line. It now
  uses the mount table, the same reading storage status uses, so a failed
  overlay mount is skipped as well as KEY1. An unreadable mount table still
  applies the confirmed document.
- **The firmware source and the chrony source have different names in the
  OpenAPI document.** They were both `Source`, and the document kept one of
  them. They are now `FirmwareSource` and `NtpSource`. `GET /api/bmc/access`
  documents `factory_password`. A field is required only when this daemon
  always sends it. The JSON a handler returns is unchanged.

### Fixed

- **A scrape of `/metrics` no longer reads the flash each time.** Every scrape
  ran `fw_printenv` to say whether an update is staged, and the U-Boot
  environment has no page cache, so an idle board read its SPI NAND every 30
  seconds for nothing
  ([BMC-Firmware#244](https://github.com/excavador-turing/BMC-Firmware/issues/244)).
  The daemon now keeps the answer and reads again when something ran
  `fw_setenv` or `fw_printenv`, inside the daemon or outside, when the last
  read failed, and otherwise once an hour. The firmware page, an install and a
  cancel still read it each time. This removes the regular reads; it is not a
  fix for the read errors in that report, whose cause is still open.
- **A password change rejects a newline, a carriage return, a colon or a NUL
  in the account name or the new password.** Those characters are how a
  second line reaches `chpasswd`. The current password is checked with the
  same validator as a login, so an empty or locked hash is a wrong password;
  before, an empty one accepted anything. A wrong current password is counted
  once, against the caller's address and against the account that asks, on the
  same ban as a failed login. Parallel guesses do not stack the ban, and a
  successful change clears both counts.
- **Login failures share one budget across source addresses.** Each address
  still has its own counter, and its ban still doubles with every miss after
  the limit. The count is now forgotten a day after the last miss, and at most
  1024 are kept. New is a second counter for all addresses together, four times
  the limit (20 by default): once it is full, addresses that have not logged in
  during the last day wait one minute before they can try a password. If wrong
  passwords keep arriving, that wait starts again, so it can last longer than a
  minute. An address that has logged in, and any open session, is not affected
  by it. Sessions and that list are kept in memory, so a daemon restart, this
  update included, clears both.
- **The time of a refusal no longer tells which accounts exist.** An unknown
  name and a locked account cost the same hash as a wrong password.
- **`force`, `allow_downgrade`, `refresh`, `fel`, `alternative_port` and
  `park` follow `0` and `false`.** They used to be true whenever the key was
  present, so `allow_downgrade=0` installed a downgrade and `force=0`
  discarded a staged update. `0`, `false`, `no` and `off` are now false. A
  value the reader does not know is refused before `force` cancels a staged
  update, so that refusal leaves the update in place. Omitting the key stays
  false. `park` is described on the firmware upload, and `alternative_port`
  on `POST /api/bmc/usb/node1` (the existing `type=usb_node1` call), the same
  way: `0` and `false` are false.
- **The hostname, the NTP sources, the firmware sources and the firmware
  catalogue cache are written so a power cut cannot leave a truncated file.**
  Each goes through the same temp-file, fsync and rename the other persisted
  files already use. The live hostname in `/proc` stays a direct write: it is
  not a file that survives a reboot.
- **A 401 no longer repeats the bearer token the client sent.** An unknown
  token used to be interpolated into `error_description` and the body. Both
  now say `token is not registered`. A header this daemon cannot parse says
  `malformed Authorization header`, and an unsupported scheme is not repeated
  either.
- **`type=reload` logs it when the restart cannot be started.** The handler
  answers success. It spawns `S94bmcd` and does not wait for it, so the
  script's exit is not logged. A failure to spawn the restart, or a panic
  in the task that spawns it, is an error in the log.
- **The OpenAPI document describes switch, address, access and TLS refusals
  as the legacy envelope.** Those handlers return
  `{"response":[{"result":"…"}]}`. The document said `problem+json`, so a
  generated client looked for `detail` and missed the reason. The bytes on
  the wire are unchanged.
- **A settings backup leaves out the usual SSH private keys and shell
  history.**
  `*/.ssh/id_*` and `.ash_history`, `.bash_history` and `.zsh_history` are
  skipped, in any case, and so are the `.bak` and `~` copies of those history
  files. A `.ssh` symlink, relative or absolute, is not followed; `id_*` in the
  directory it points at is still left out. This does not find every key: one
  with another name, or one reached through a chain of links, can still be in
  the archive, so keep a backup as private as the board itself. A fifo in the overlay, such as
  `/run/initctl`, no longer cuts the archive short after its first bytes. The shadow files, TLS keys and host keys were already
  left out. `authorized_keys`, `config` and `known_hosts` still go.
- **An upload longer than its declared length is refused.** The byte count
  used to wrap when it was subtracted from the declared length, so a body
  that overshot could be reported as a huge shortfall. The extra bytes are
  not written, and a genuine shortfall uses a saturating subtraction. A
  cancel that is already pending wins over the end of the copy, so those
  bytes are not parked, installed, or booted. A copy that ends short of the
  declared length is deleted the same way.
- **Two client CA uploads at the same time are checked one by one.** They
  shared a temporary file, so one could be judged by the other's bytes.

## [2.52.1] — 2026-12-18

Thank you, Ed Marshall ([@logic](https://github.com/logic)), for finding and
fixing the certificate chain
([#106](https://github.com/excavador-turing/bmcd/pull/106)). With Let's
Encrypt certificates on a BMC, the chain went missing at the first reboot.

### Fixed

- **An installed certificate keeps its chain across a restart.** The install
  endpoint serves the leaf and intermediates it is given straight away and
  writes them all to the certificate file, but startup read only the first
  certificate from that file. After a BMC reboot the board served a CA-issued
  certificate with no intermediate, and clients that do not fetch
  intermediates themselves (curl, tpi, most libraries) refused it. Startup now
  loads the whole chain, as does the reset to the board's own certificate.

### Security

- **`serde_json` 1.0.157, from 1.0.154.** Three advisories against the
  older version: parsing a `Value` from untrusted input could overflow the
  stack ([RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659)),
  deserializing a `RawValue` from a `Map` skipped JSON validation
  ([RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650)), and a
  `bool` map key could produce an error message that is not UTF-8
  ([RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649)). The
  daemon parses the JSON bodies of API requests with it. Only `Cargo.lock`
  changes.

## [2.52.0] — 2026-12-06

### Changed

- **The API accepts TLS 1.3 only.** A client pinned to TLS 1.2 can no longer
  open it. That includes OpenSSL older than 1.1.1, and Windows PowerShell 5.1
  `Invoke-WebRequest` on Windows 10, whose Schannel has no TLS 1.3. There is
  no setting to turn 1.2 back on; the way back is an older firmware.

## [2.51.3] — 2026-11-26

### Fixed

- **A node's power-on time is no longer inflated, or cut short, by a step of
  the clock.** The time is a difference, and the daemon took it between two
  readings of the wall clock. On a v2.4 board the clock has no battery: after a
  reboot of the BMC the kernel starts from a stale time, the daemon stamps the
  nodes it powers back on, and chronyd steps the clock forward about two
  minutes later. We measured it on our own v2.4 board (firmware v2.58.0-rc.2,
  bmcd 2.51.2): chronyd stepped the clock by 130.4 s, and node 1 reported 139 s
  and then 153 s when it had been on for about 30 to 45 s. Any other step does
  the same, in either direction: NTP on any board, or `date` by hand. The
  stamp now also records the boot clock (`CLOCK_BOOTTIME`, which a step of the
  wall clock does not move) with the kernel's boot id, and within one boot the
  time is the difference of the boot clock; a restart of the daemon keeps it
  exactly. A stamp from an earlier boot, which only a board that keeps its nodes
  powered through a reboot of the BMC has, is still read by the wall clock, as
  the boot clock cannot span a reboot. The stamps made by 2.51.2 and earlier
  have no boot clock and are read by the wall clock until the node is switched
  on again. The API, `bmcd_node_power_on_seconds` and the stored `node_info` are
  unchanged; the boot clocks are stored under a key of their own. The original
  report was DingoDogz's (Discord). Thank you.

## [2.51.2] — 2026-11-25

### Fixed

- **The Power page's "last power on" time restarts when the BMC reboots and
  powers the nodes back on.** On a v2.4 board a reboot of the BMC (after a
  firmware update, for one) cuts the power of the nodes, and the daemon switches
  them back on at start. The daemon compared the nodes it was restoring with
  the state it had stored, saw no change, and left the time of the last switch
  from the UI or the API, so the page showed a stale one. A cold boot now stamps
  every node it powers on with the time of the start and clears the stamp of the
  ones it leaves off; a restart of the daemon under running nodes keeps the
  stamps as they were. Reported by DingoDogz (Discord). Thank you. A reboot of a
  node from inside the node does not cut its power, so the BMC cannot see it and
  the time does not change.

## [2.51.1] — 2026-11-25

### Fixed

- **The web serial console no longer closes when the browser falls behind the
  UART.** At 1500000 baud the console ended with `close code 1011: channel
  lagged by 2`. The read fan-out held 8 chunks, and a client that fell that far
  behind got an error from the broadcast channel, which the session turned
  into a close. Reported by DingoDogz (Discord), on an RK1 running Talos. Thank
  you. A client that lags now stays attached, and the stream carries a line
  where the output was lost, `[bmcd: N chunks of console output skipped, the
  browser fell behind]`; it is logged at most once every ten seconds per
  client. The fan-out holds 256 chunks, 2 MiB at most per node (a chunk is one
  read of the port, at most 8 KiB). The worker also no longer stops reading a
  node when the last client leaves at the moment a chunk arrives.

## [2.51.0] — 2026-11-25

Update safety. Five reports against the firmware's update path, four of them
from Adrian Berger ([@adberger](https://github.com/adberger)), whose
deterministic simulation of a board under power cuts, reboots and concurrent
installs found them, and one from Daniel Steinhauf
([@danste22](https://github.com/danste22)). The scripts that do the work are in
BMC-Firmware; this is the daemon's half. Thank you both.

Two fixes to how the daemon handles a node's power, reported by Daniel
Steinhauf ([@danste22](https://github.com/danste22), BMC-Firmware#122) and
[@adberger](https://github.com/adberger) (BMC-Firmware#129). Thank you both.

### Added

- **`POST opt=set&type=firmware_unstage` cancels a staged update**
  (BMC-Firmware#124, Daniel Steinhauf). The next boot starts the firmware that
  is running, and `firmware_slots` reports nothing staged. POST only, like every
  state change; also `POST /api/bmc/firmware/unstage`, documented in the OpenAPI
  document. It runs the firmware's `/sbin/osunstage`, which clears `nextboot`
  *before* it removes the notes. It takes the staging lock first, so an install
  that is still writing is a 409, and it is a 409 too while the new firmware is
  being checked on its first boot. With nothing staged it is not an error and
  answers 200. It answers with the slots document, so a client sees the result
  without a second request.
- **One staging lock** (BMC-Firmware#127, Adrian Berger). The upload path,
  `firmware_install` and the firmware's scripts share one `flock` on
  `/run/firmware-stage.lock`. A second stager gets a 409 `an update is being
  staged; try again when it has finished`, taken before any byte is sent.

### Changed

- **`force=1` means "cancel what is staged, then stage this", on both
  `type=firmware` and `firmware_install`** (BMC-Firmware#128, Adrian Berger).
  `firmware_install` answered 409 "pass force=1 to replace it" and then, with
  `force=1`, skipped its own check and ran `tpi-selfupdate`, which has no force
  option and refused with a 400. Both endpoints now cancel the staged update
  first (the same operation as `firmware_unstage`, under the lock) and go on to
  stage; the 409 names all three ways out: reboot, `firmware_unstage`, `force=1`.
  If the install that follows fails, nothing is staged and the board boots what
  it runs. The upload path used to write over the staged volume with `nextboot`
  still pointing at it.
- **A firmware transfer is refused while another transfer is running**
  (BMC-Firmware#127). `request_transfer` replaced the running transfer;
  dropping its context cancels its copy but not an `osupdate` already writing.
  A node flash keeps replacing, as before.
- **The upload path hands `osupdate` its staged-version note, instead of
  writing it afterwards** (BMC-Firmware#126, Adrian Berger). `osupdate` installs
  it and syncs it before it arms `nextboot`; a reboot or a power cut between the
  two used to arm an image with no note, and the promotion gate then skipped its
  version check. The note body is unchanged.
- **The promotion history counts "tentative boot; checking" lines**, not any
  line containing "tentative boot". `S99postupdate` now also writes "tentative
  boot did not complete; staged vX discarded" when a power cut left the notes of
  an update that never booted (BMC-Firmware#131, Adrian Berger); that line is
  not an attempt.
- **A node that was running is switched back on after a flash.** The end of a
  flash used to switch the node off whatever it had been doing, so a node that
  was running stayed dark until somebody switched it on, and a script that
  flashed and then waited for the node to boot waited forever. The daemon now
  notes whether the node was on before it switches it off to flash. After a
  successful flash (and the CRC check, when it runs) a node that was on is held
  off for the settle time and switched on again with the USB boot pin released,
  so it boots the new image; a node that was off stays off. After a failed or
  cancelled flash the node is left off, so a half-written image does not boot,
  and the log says why. The log line for the end of a flash now says what
  happened to the node: "switched back on" or "left off", with the reason.
  **Behaviour change:** anyone who relied on a flashed node staying off must
  switch it off before flashing. (BMC-Firmware#122)
- **`type=reset` goes through the same path as a power request.** The reset
  drove the rails directly and never touched the power state the API reports,
  so a reset of a node that was off powered it on while the API still said off,
  and a power-off sent during a reset was undone when the reset turned the rail
  back on: the API said off and the module ran. Now a reset and a power request
  are serialised by one lock and recorded the same way, and the lock is held for
  the writes only, never while the node is held off. The node reads off while it
  is held off and on again when it is back. A power request that names the node
  during a reset cancels the switch-on that is waiting, so a power-off leaves the
  node off and the state says off. (BMC-Firmware#129)
- **A reset of a node that is off is refused with a 409** ("Node 2 is off, so
  there is nothing to reset; switch it on first"), where it used to power the
  node on. BMC-UI already disables the reset button for a node that is off.
  **Behaviour change:** a client that used `type=reset` to switch a node on must
  use `type=power`. (BMC-Firmware#129)

## [2.50.2] — 2026-11-24

A security release: the serial console WebSocket refuses a handshake opened from
another site. Found in our own review of 2.50.1.

### Security

- **The serial console WebSocket refuses a handshake opened from another
  site.** `/api/bmc/serial/ws` reads and writes a node's UART. A handshake is
  a `GET`, so the cross-site refusal, which is applied to state changes, did
  not see it, and a browser does not hold a WebSocket to the same-origin
  policy. Behind a reverse proxy that authenticates with a client certificate
  the browser sends no token of its own, so a page on another site, or on a
  sibling host of the same site, could open the console. Directly on the board
  it was not reachable this way: the web interface puts a bearer token in the
  subprotocol and a browser's Basic credential is refused. A handshake whose
  `Sec-Fetch-Site` is anything but `same-origin` or `none` is now 403, and
  without that header (an older browser) so is one whose `Origin` is not the
  `Host`: host and port are compared, the scheme is not, and a missing port is
  the scheme's default. A client that sends neither header (`tpi`, `curl`) is
  served as before, and the web interface, which opens the socket on its own
  host, is not affected. Found in our own review. The refusal is made before
  any credential, certificate or identity header is read.

## [2.50.1] — 2026-11-24

A security release: a percent-encoded path could get past the refusal of a
state change over `GET`/`HEAD` and the cross-site refusal (BMC-Firmware#132),
and `bmcd.bin` was renamed into place without a flush (BMC-Firmware#130). Both
were reported by adberger ([@adberger](https://github.com/adberger)), who found
them with a deterministic simulation test of the board and by reading the code.
Thank you.

### Security

- **A percent-encoded path no longer slips past the GET and cross-site
  refusals.** The policy that answers 405 to a state change over `GET` or
  `HEAD` and 403 to a cross-site one compared the raw request path with
  `/api/bmc`, while the router matches the percent-decoded path, so
  `/api/b%6dc`, `/api/bm%63` and `/%61pi/bmc` reached the same handlers as
  `/api/bmc` without either refusal. Authentication still applied; what was
  lost is the protection against a credential the browser attaches by itself
  (a client certificate, or a trusted proxy's identity header). Now:
  - the policy, the factory-password gate and the login path all read the
    path the router matched (`ServiceRequest::match_info`), so they cannot
    disagree with the router;
  - as defence in depth, a request under `/api/bmc` whose path has a `%` in
    it is refused with 400 before anything else is asked of it. No client
    encodes the path of this API (the web interface and `tpi` send fixed words
    and a numeric upload handle); query strings may still be encoded;
  - the legacy `?opt=set` handler itself answers 405 to `GET` and `HEAD`, so a
    spelling the middleware missed still cannot change state.

  Tests put the middleware behind a router, as `main` does, and send every
  spelling of the report, double encodings, doubled slashes, dot segments and
  other case over `GET`, `HEAD` and `POST`, with and without
  `Sec-Fetch-Site: cross-site`, and check that a legitimate `POST`, a read and
  an encoded query are still served. Reported by adberger
  ([@adberger](https://github.com/adberger)) in BMC-Firmware#132, found by
  deterministic simulation testing. Thank you. (BMC-Firmware#132)

### Fixed

- **`bmcd.bin` is replaced durably.** The store that holds the power state, the
  USB mode and the node information was written to a `.new` file beside it and
  renamed over `bmcd.bin` with no flush of the data before the rename. On UBIFS
  a power cut could leave the rename on flash and the data not, and bmcd then
  started on new, default storage. It now goes through `write_durably`, like the switch,
  address, TLS and access files: the data is flushed before the rename and the
  directory after it, a temporary left by an interrupted write is cleared, and
  a write that fails leaves the old file in place and the store marked
  changed, so the next sync tries again. Reported by adberger
  ([@adberger](https://github.com/adberger)) in BMC-Firmware#130, found by
  reading the code while building a deterministic simulation test for the
  board. Thank you. (BMC-Firmware#130)

## [2.50.0] — 2026-11-24

Two changes, both from
Daniel Steinhauf ([@danste22](https://github.com/danste22)): his move to
`rockusb` 0.4 (step 3 of BMC-Firmware#93, three RK1 flashes tested on a board)
and the `opt-level` suggestion he made in the same issue. Thank you, Daniel.

### Changed

- **`sha2`, `crc` and `crc32fast` are built at `opt-level = 3`.** The release
  profile stays `"z"` (size) for everything else; these three crates run the
  per-byte loops of a flash (the SHA-256 of the image as it streams in, the
  CRC-64 of what is written to the node, the CRC-32 of the board information
  EEPROM), where size-optimised code is slowest, and cost a few KB at level 3. Suggested by Daniel Steinhauf
  ([@danste22](https://github.com/danste22)) in BMC-Firmware#93. Since
  BMC-Firmware#117 the firmware build leaves this profile alone, so it is what
  reaches the board. (BMC-Firmware#93)
- **The RK1 flash path uses `rockusb` 0.4.** `rockusb` 0.2.0 to 0.4.0, the
  library that puts an RK1 (RK3588) into USB download mode and loads its SPL
  loader before the eMMC is written; the bytes sent to the board are the same.
  Written by Daniel Steinhauf ([@danste22](https://github.com/danste22)) in
  [#85](https://github.com/excavador-turing/bmcd/pull/85), who flashed an RK1
  three times with it (step 3 of BMC-Firmware#93). New in the lock:
  `maybe-async-cfg` and the proc-macro crates it builds with (`manyhow`,
  `proc-macro-utils`, `pulldown-cmark`, `syn` 1), and `strum` 0.28; `thiserror`
  1 goes. All come from crates.io and passed `cargo deny`.

## [2.49.0] — 2026-11-24

The release that ends the transition 2.48.0 began: a state change over GET is
refused whatever the credential, so the clients (`tpi` 2.0, BMC-UI 4.8.0) must
be on POST first. It also sends a Content-Security-Policy with the web
interface, and records two dependency decisions.

Thanks to Daniel Steinhauf ([@danste22](https://github.com/danste22)) for
BMC-Firmware#109 and its fix (#73, carried by #83, his commit is in the history
under his name), and for the review that found the rest (BMC-Firmware#93,
#99).

### Breaking changes

- **Every state change over GET is refused, whatever the credential.** 2.48.0
  still served the GET forms of a state change (every `opt=set` type, the
  upload cancel and the backup) when they carried a Bearer token, so that older
  `tpi` and BMC-UI kept working. That transition is over: those requests now
  answer 405 with `Allow: POST`, with a Bearer token, with Basic or with none.
  The backup, the cancel and the transfer are routed on POST only, and the
  OpenAPI document no longer lists their GET forms. A workstation `tpi` must be
  2.0 or newer, a separately served BMC-UI must be 4.8.0 or newer, and scripts
  must use `curl -X POST`. (#73, carried by #83;
  BMC-Firmware#109, found by Daniel Steinhauf
  ([@danste22](https://github.com/danste22)), who also wrote the fix.)

### Security

- **RUSTSEC-2026-0594 (`cookie` 0.16, via actix-web) is accepted, with the
  reason in `deny.toml`.** The advisory is AES-GCM nonce reuse in
  `PrivateJar::add` and `add_original` after `fork()`. That API exists only
  behind cookie's `private` feature, which actix-web does not enable (the
  lockfile has no `aes-gcm`), bmcd sets no cookies and authenticates with
  Bearer tokens, and the daemon does not fork. The fixed cookie 0.18.3 is out
  of reach: the newest actix-web (4.20.0) still requires `cookie ^0.16`. To be
  revisited when an actix-web release moves to a fixed cookie. Found by the
  weekly advisories job that Daniel Steinhauf ([@danste22](https://github.com/danste22))
  asked for in BMC-Firmware#93. (#80)
- **The interface is served with a script-restricting Content-Security-Policy.**
  The UI responses carried only `frame-ancestors 'none'`; they now send
  `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';
  img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src
  'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`, so an
  injected `<script>` or inline handler does not run and a page cannot post a
  form elsewhere. It was written against the BMC-UI 4.8.0 bundle: one module
  script and its chunks from the same origin, no inline script, no `eval`, no
  worker, fonts as files, and the API, the upload and the serial console
  WebSocket on the same host. `'unsafe-inline'` stays for styles only (the
  terminal and the theme switch add `<style>` elements). `connect-src 'self'`
  matches a same-host WebSocket in current browsers (Safari before 15.4 did
  not). The policy applies to the documents the board serves; when the
  interface is served by a fleet pod, that pod's policy governs the page and
  the board only answers API calls, which a CSP does not restrict. A custom
  `www` bundle that needs more (an external host, an inline script) has to be
  built to this policy. (#81, BMC-Firmware#99; found in the review by Daniel
  Steinhauf ([@danste22](https://github.com/danste22)).)
- **bincode 1 stays for `bmcd.bin`, on purpose:** see `deny.toml`
  (RUSTSEC-2025-0141). (#82)

## [2.48.0] — 2026-11-24

A security release. It carries the fixes from a review of the BMC's web and
command interface, and several of them change what a client may send, so read
the breaking changes before updating a board that scripts or older clients
talk to.

Thanks to Daniel Steinhauf ([@danste22](https://github.com/danste22)) for a
careful security review of the BMC (BMC-Firmware#88–#101, #109, #110, #112) and
for the fixes in this release: #64, #65, #66, #70 (merged through #76), #71
(through #78), #72 (through #77) and #74. His commits are in the history under
his name.

### Breaking changes

- **A firmware file name must be one safe path component.** For
  `type=firmware`, a `file` outside `[A-Za-z0-9._-]` (a space, brackets, a
  slash, `;`) or `.` or `..` is refused with 400 before anything is written;
  a second browser download named `tp2-bmc-firmware (1).tpu` has to be renamed
  first. A node flash never uses the name as a path, so `image (1).img` is
  still accepted there. (#64, BMC-Firmware#88)
- **The login body is capped.** `POST /api/bmc/authenticate` with a body over
  4 KiB answers 413, and one that is not complete within 5 seconds answers
  408. (#65, BMC-Firmware#89)
- **A state change over GET needs a Bearer token, and is refused otherwise.**
  Every `opt=set` type on `/api/bmc`, the upload cancel and the backup are
  state changes, and they are POST now. Their GET forms are still served for
  one more release, but only with an `Authorization: Bearer` header, so that
  older `tpi` and BMC-UI keep working; with Basic or with no credential they
  answer 405 with `Allow: POST`. Scripts should use `curl -X POST`. The GET
  forms go in a later release, once the clients send POST. (#72 through #77,
  BMC-Firmware#99)
- **Scripts on the board need the local token.** The loopback exemption is
  gone: a request from `127.0.0.1` with no credential answers 401 like any
  other. At every start the daemon writes a 64-character token to
  `/run/bmcd/local-token` (directory 0700, file 0600) and accepts it as a
  Bearer token from a loopback peer only. It does not expire, a password
  change does not drop it, and a restart replaces it:
  `Authorization: Bearer $(cat /run/bmcd/local-token)`. The `tpi` on the board
  does this from the matching `tpi` release.
- **Basic is refused on a browser's request.** A request that carries
  `Origin`, `Referer` or any `Sec-Fetch-*` header is refused when it
  authenticates with Basic: use the login form (Bearer).
- **A cross-site state change answers 403.** A state change whose
  `Sec-Fetch-Site` is `cross-site` or `same-site` is refused, whatever the
  credential.
- **A password change ends every session, the caller's included.** BMC-UI
  tabs and cached `tpi` tokens sign in again with the new password. (The code
  already did this; the API text said sessions keep working.) The new
  `POST /api/bmc/logout` revokes just the token that sends it.
- **A backup no longer holds secrets.** It leaves out `etc/shadow`,
  `etc/shadow-`, `etc/gshadow*`, every `.pem` or `*key*` under `etc/ssl`, and
  the SSH host keys (`etc/ssh/ssh_host_*`, everything under `etc/dropbear/`).
  A restore only writes what the archive holds, so the board it goes back onto
  keeps its own password, certificate and host keys. A failure part-way now
  aborts the download instead of ending a short archive behind a 200.
- **HTTP/2 is gone.** The listener spoke HTTP/1.1 only in practice (ALPN never
  selected h2), and now the HTTP/2 code is not in the daemon. Browsers and
  `curl` are unaffected; a client that forces h2
  (`curl --http2-prior-knowledge`) fails. (#71 through #78, BMC-Firmware#93)
- **A flash starts about one second later.** A node that was running is now
  held off for one second before it is switched on to flash, the time a reset
  already waits; a node that had not powered down in a fraction of a second
  never read the USB boot pin, and the flash failed with "USB boot device did
  not appear". (#74, BMC-Firmware#112)

### Security

- **A caller-chosen firmware name no longer reaches a shell.** It was joined
  onto the staging directory and interpolated into `sh -c`, so an absolute
  path or `../` wrote outside it and shell characters in a URL's last segment
  became part of the command. `osupdate` now runs with the path as one argument
  and no shell. (#64, BMC-Firmware#88)
- **Logging in no longer holds the one authentication lock while the body is
  read or the password is hashed.** The login handler held it across an
  unbounded read and a `sha512_crypt`; the body is now read first (see the
  cap above), the hash is checked on the blocking pool without the lock, and
  the lock is taken again only to update the session map. Basic is split the
  same way, and the middleware no longer holds the lock while the route runs.
  A stored hash that `crypt` cannot read is a check failure, not a wrong
  password. (#65, BMC-Firmware#89)
- **A page on another site can no longer change the board through the
  browser's stored Basic credentials**, and the UI responses send
  `frame-ancestors 'none'`, `nosniff` and `X-Frame-Options: DENY`.
  (#72 through #77, BMC-Firmware#99)
- **The serial history is off the unsound ring buffer.** `circular-buffer` 0.1
  can leave its pointers on uninitialised memory if a drop panics; the serial
  log uses the 2.0 fixed buffer. `humantime` (unmaintained, RUSTSEC-2026-0542)
  is replaced by a small formatter, and the lockfile is refreshed inside the
  current requirements, so the patched crates are in. (#71 through #78,
  #66; BMC-Firmware#93, #91)

### Fixed

- **A switch command no longer blocks a worker, and a client that goes away
  mid-change no longer lets the next one interleave.** `ip` and `bridge` ran
  on an async worker while the switch lock was held; they now run on a blocking
  thread, and the lock is not held across the wait. The turn that makes switch
  changes one at a time now travels with the commands rather than with the
  request: when a client disconnected in the middle of an apply or a revert,
  the turn was released while the commands kept running, the next change
  could interleave, and the running configuration was never recorded. Now the
  change finishes and records itself, and the next one waits. Reading the switch
  back from the kernel after a failed apply also runs on a blocking thread.
  (#70 through #76, BMC-Firmware#96)
- **A firmware copy that stops deletes its staging directory.** (#76)
- **The shadow watcher no longer panics or stops.** When the file is replaced
  or the watch fails it builds the watch again with backoff and reloads, so
  password changes keep being noticed. (#76)
- **A persistency value that cannot be read or written is an error the API
  reports**, instead of a panic or a silent default; only the console speeds at
  startup fall back to 115200, with the error logged. (#76)

### Changed

- **CI reports advisories on their own.** `cargo deny check advisories` runs
  in a job of its own that reports and does not block pull requests, plus a
  weekly run on `hive` that does fail, so a new RUSTSEC entry no longer turns
  every pull request red. `deny.toml` lists the advisories that are known,
  each with its reason (actix-files RUSTSEC-2026-0443, Windows short names
  only; bincode RUSTSEC-2025-0141, waiting for a reader of the existing
  `bmcd.bin`; chrono RUSTSEC-2026-0543, unmaintained, not vulnerable). (#78)
- **The release profile is fat LTO with one codegen unit** (it was thin LTO
  with 16), which makes the armv7 binary about 21 % smaller (11,185,280 to
  8,777,724 bytes, stripped). Buildroot overrides the release profile for every
  cargo package (`CARGO_PROFILE_RELEASE_LTO=false`, 16 codegen units,
  `opt-level` 2), so the board image does not get the smaller binary from this
  change; that needs a separate firmware change. (#78)
- **The tests use `tempfile` instead of `tempdir`**, which also drops
  `remove_dir_all` from the dependency tree. (#78)

## [2.47.0] — 2026-11-21

The daemon reads the latch shadow word from the kernel's sysfs attributes, and
says the v2.4 caveat where the reboot endpoint claimed the modules keep running.

The shadow-word contract is the one that the kernel's gpio-latch patch keeps
with the bootloader, which [@danste22](https://github.com/danste22) (Daniel
Steinhauf) carried to 6.18 (with the original idea from Sven Rademakers, whose
2024 patch in turing-machines/BMC-Firmware started it). Thanks to both.

### Changed

- **The reboot endpoint no longer says the compute modules keep running on
  every board.** The OpenAPI summary of `POST /api/bmc/reboot` and the README
  now say what is true of both revisions: on a v2.5 board the modules keep
  running (the daemon adopts the live power state), on a v2.4 board a BMC
  reboot power-cycles them. Text only; no behaviour changes.
- **The switch rollback paths are now covered by tests.** A confirm whose
  `switch.json` write fails keeps the change pending (and the same token
  confirms once the disk allows it, or the window puts the old configuration
  back); an apply that fails in the middle of a plan runs the way back and
  reports the first error; the timer's revert goes on past a failing command.
  The behaviour itself shipped in 2.45.0; this pins it.
- **The latch shadow is read from the kernel's sysfs attributes first.** Where
  the firmware's gpio-latch driver exports `shadow` and `shadow_valid` under
  `/sys/bus/platform/devices/gpio-latch/`, the daemon reads the boot cookie
  state and the shadow word from there and no longer maps SoC SRAM through
  `/dev/mem`. On firmware without the attributes (every firmware up to and
  including v2.52.0), or when they cannot be read or make no sense, it reads
  `/dev/mem` as before, and on a v2.4 board or where neither can be read it
  still reads the node enable lines. What counts as a powered node does not
  change. The shadow-word contract with the bootloader is the one
  [@danste22](https://github.com/danste22) carried to 6.18, from Sven
  Rademakers' 2024 patch.

## [2.46.0] — 2026-11-20

A reboot of the BMC on the 6.18 kernel is no longer read as a cold boot.

The fix reads the latch shadow word that the kernel's gpio-latch patch keeps in
SoC SRAM, the cooperative contract with the bootloader that
[@danste22](https://github.com/danste22) carried to 6.18 (with the original
idea from Sven Rademakers, whose 2024 patch in turing-machines/BMC-Firmware
started it). Thanks to both.

### Fixed

- **A reboot of the BMC on the 6.18 kernel no longer reads as a cold boot.**
  The daemon logged `cold boot: restoring persisted power state` on every
  start, with all four modules powered and running, where on the 6.12 kernel it
  logged `adopted live power state`. The state was restored from the database
  instead of adopted, so a node that was off in the database but on in fact was
  switched off. Two causes. The node enable lines were requested as outputs
  with no value, which drives them to 0; the 6.18 gpio-latch driver writes that
  into the latch and its shadow, so the read that followed saw "all off" (the
  6.12 driver ignored the request). And the enable lines alone cannot tell a
  running board from a cold one: they are active low, and the bootloader clears
  every latch on a cold boot, which reads as "enabled". The daemon now reads the
  boot cookie and the latch shadow word that the bootloader and the kernel keep
  in SoC SRAM (read-only, through `/dev/mem`, no line is touched) and counts a
  node as powered when the ATX latch is set and its enable latch is asserted.
  A cold boot clears the ATX latch, so it still restores the persisted state.
  The enable lines are requested with what the board is doing, so starting the
  daemon no longer holds running modules in reset for a moment. Where the shadow
  cannot be read, and on a v2.4 board, the daemon reads the enable lines as
  before.

## [2.45.0] — 2026-11-20

Adds LACP to the switch: the two uplink ports can now be one 802.3ad bond.

Thanks to [@danste22](https://github.com/danste22), who wrote the LACP uplink
in [#50](https://github.com/excavador-turing/bmcd/pull/50); it was carried on
as [#56](https://github.com/excavador-turing/bmcd/pull/56) with his original
commits kept, under his authorship, and review fixes on top.

### Added

- **LACP (`SecondUplink::Lag`) on Flat and Trunk.** `bond0` (802.3ad) carries
  the uplink VLANs; ge0 and ge1 are empty slaves. The presets list shows them
  as `flat-lag` and `trunk-lag`; the value to send is the preset's `preset`
  field, for example `{"preset":"flat","second_uplink":"lag"}`. Split stays
  incompatible with LAG. The bond is created with `xmit_hash_policy layer2+3`
  and `lacp_rate fast`, live and in the `interfaces` stanza: the switch copies
  the bond's hash when it joins, and the kernel default `layer2` put two
  nodes' uploads on one member. With DHCP, `br0` gets
  `udhcpc-opts "-t 25 -T 2"` so the lease waits for LACP to reach
  Distributing. The confirm window watches `bond0`. LACP needs ifupdown-ng's
  bond executor on the image. (thanks [@danste22](https://github.com/danste22), [#50](https://github.com/excavador-turing/bmcd/pull/50)/[#56](https://github.com/excavador-turing/bmcd/pull/56))

- **A confirmed switch change also writes `/etc/network/interfaces`.** One
  locked writer, shared with address confirm. A `# bmcd-switch:` header carries
  the document, and `bond0`, `bridge-ports` and the `post-up` lines come from
  it, so a reboot brings the bond and the VLANs up before this daemon starts.
  (thanks [@danste22](https://github.com/danste22), [#50](https://github.com/excavador-turing/bmcd/pull/50)/[#56](https://github.com/excavador-turing/bmcd/pull/56))

- **A document without `second_uplink` is read one way, whatever it came in
  by.** The file on the overlay, the `interfaces` header and an API body all
  infer it from the ports and STP (a Split, or a Trunk with ge1 off, is
  `off`; STP on is `redundant`; `bond0` in the ports is `lag`), instead of the
  API defaulting to `redundant` while the file inferred.

### Changed

- **Upgrading rewrites an address-only `interfaces` once.** A board whose
  `interfaces` was written by an earlier bmcd as the address alone has it
  rewritten at the first start of this version, now carrying the switch's own
  boot lines (and `bond0` when LACP is confirmed). The log line says so. A
  file written by hand is never rewritten by this.

- **A hand-written `interfaces` holds up LACP only.** LACP is the one change
  that needs the file (`bond0` has to exist before this daemon starts), so
  only an apply that asks for `second_uplink: lag` over a hand-written file is
  refused, with a 409, unless the request carries `replace_hand_written: true`
  (a copy of the file is kept when the change is confirmed). Every other
  change is applied live and persisted in `switch.json` as before, and a
  hand-written file is left alone, at confirm and at boot. A hand-written file
  whose address cannot be read (not DHCP, not a static address with a netmask)
  is refused instead of turned into DHCP. The 409 names the options a client
  has: the interface's checkbox, `tpi --replace-hand-written`, or the field in
  the request; the clients grow them separately.

- **The OpenAPI request bodies of `PUT` and `validate` on the switch are the
  `SwitchPreset` and `SwitchDocument` components,** with `window_s` and
  `replace_hand_written` beside them, instead of a hand-written `properties`
  list that had already drifted from them.

### Fixed

- **A confirm window that never starts is no longer a trap.** The window
  starts when the uplink forwards. With LACP that is easy to miss (an uncabled
  port, a switch with no LACP on the other end, a bond that never
  negotiates), and the board was then off the network with nothing to put it
  back until a power cycle. A change whose uplink has not forwarded within
  `window_s` plus 60 seconds of the apply is now put back anyway. (review of
  #50)

- **A failed LACP apply no longer takes down a bond it did not make.** A
  `bond0` that already exists and is not the running document's (a
  hand-written file, an earlier run) refuses the apply with a 409 and changes
  nothing. A failed apply undoes only what it did: the bond is deleted only if
  this apply created it. (review of #50)

- **Boot heal checks the kernel, not just the file.** When `interfaces`
  matches the confirmed document, heal now also checks that `bond0` exists for
  LACP, that `br0` has `vlan_filtering` as the document says, and that each
  front port holds its VLANs, and runs the `post-up` plan once if they are
  missing. A `br0` whose DHCP failed before `post-up` ran no longer leaves
  bmcd believing in VLANs that were never programmed. A hand-written
  `interfaces` is still left alone, and a `bond0` it made is not made again.
  (review of #50)

- **A revert does not stop at the first error, and reports what is there.**
  The timer and a requested revert now try every step even if one fails (a
  half-moved ge0 and ge1 left the board stranded), and the document reported
  as running is then read back from the kernel instead of assumed.
  (review of #50)

- **`post-up` lines that delete the bridge's own VLAN end in `|| true`.**
  `ifupdown` stops at a `post-up` that fails, and the delete of an entry that
  may not exist must not cancel the lines after it.

- **Confirm reads the clock once.** The check and the commit used two
  readings; if the window ended while the two files were being flushed, the
  commit refused after both were written, and the timer then put the old
  document back under a configuration nobody confirmed. (review of #50)

- **The preview warnings for a LACP document ask about `bond0`,** not about
  ge0 and ge1, which are empty slaves by design.

## [2.44.0] — 2026-11-20

Answers <https://github.com/excavador-turing/BMC-Firmware/issues/81> and
<https://github.com/excavador-turing/BMC-Firmware/issues/82>, and takes the
serial speed back to its default.

Thanks to the people outside the project who made this release:
[@cloudlabworks](https://github.com/cloudlabworks) for
[#39](https://github.com/excavador-turing/bmcd/pull/39) and
[#40](https://github.com/excavador-turing/bmcd/pull/40), and
[@danste22](https://github.com/danste22) for
[#48](https://github.com/excavador-turing/bmcd/pull/48) (carried on as
[#51](https://github.com/excavador-turing/bmcd/pull/51)) and
[#49](https://github.com/excavador-turing/bmcd/pull/49) (carried on as
[#52](https://github.com/excavador-turing/bmcd/pull/52)). Their original
commits are in those pull requests.

### Changed

- **The toolchain named in the Justfile and the README is 1.98.1.** Both still
  said 1.85, which CI left behind long ago; `rust-toolchain.toml` has pinned
  1.98.1, the version the firmware builds with. Documentation only.
  (thanks [@cloudlabworks](https://github.com/cloudlabworks), #40; the README
  in #53)

### Fixed

- **A session token the daemon had forgotten counted as a wrong password.**
  Tokens live in memory, so a restart forgets all of them, and an expired
  token is dropped from the store. A browser tab or script still sending one
  got a 401 for each request, and each 401 counted toward the peer's ban
  exactly like a wrong password. A page that fires several requests at once
  could therefore ban its own address after a BMC reboot, and the correct
  password typed from that machine was then refused with a 429. An unknown
  token is still refused with the same 401 and `Bearer` challenge, but no
  longer counts. A 64-character random token cannot be guessed, so counting
  it gave no protection. A ban that already stands still refuses tokens.
  (thanks [@cloudlabworks](https://github.com/cloudlabworks), [#39](https://github.com/excavador-turing/bmcd/pull/39))

- **Confirmed config files are flushed to flash before rename.**
  `switch.json`, `/etc/network/interfaces`, access overrides, the managed
  client CA, and TLS key/cert pairs were written with temp+rename and no
  `fsync`. On the UBIFS overlay a power cut just after confirm could leave a
  correctly named empty or truncated file — Flat with no UI error for the
  switch document, or no network at boot for `interfaces`. One helper,
  `write_durably`, now syncs the data and the directory (one `<name>.tmp`
  per target, opened exclusively, a stale one from an interrupted write
  removed first; a directory sync failure after rename is logged, not
  treated as a failed write). (thanks [@danste22](https://github.com/danste22), [#48](https://github.com/excavador-turing/bmcd/pull/48) → [#51](https://github.com/excavador-turing/bmcd/pull/51); fixes BMC-Firmware#81)

- **Split and Trunk left the BMC on VLAN 1.** `plan()` skipped `PortId::Bmc`
  because it has no netdev. The BMC's membership is the bridge `self` entry
  (`bridge vlan … dev br0 … self`). Without that, Flat→Split/Trunk cleared
  VID 1 from the front ports while `br0` stayed on the kernel default, the
  board went unreachable, and the confirm window reverted the change. The
  planner now emits those `self` lines, the BMC's new VLAN added BEFORE the
  old one is deleted so the BMC is never in none, and a failed delete of a
  `self` entry (a bridge that never had it) no longer stops the plan.
  (thanks [@danste22](https://github.com/danste22), [#49](https://github.com/excavador-turing/bmcd/pull/49) → [#52](https://github.com/excavador-turing/bmcd/pull/52); fixes BMC-Firmware#82)

- **`{"NodeN":{"uart_baud":null}}` answered 200 and changed nothing.** The
  serial speed of a node starts as `null` (the default, 115200), but there was
  no way back to it: a request could not tell `null` from a field left out, and
  both kept the stored speed. Now `null` clears the stored speed and the open
  port goes back to 115200 at once, without disconnecting the web console; a
  field left out of a request still keeps what is stored. A configuration
  import behaves as before: a file with no speed for a node leaves it alone.

## [2.43.0] — 2026-11-14

Answers <https://github.com/excavador-turing/BMC-Firmware/issues/76>.

### Added

- **A shared console device per node for tools on the BMC: `/dev/ttyNode1` to
  `/dev/ttyNode4`.** `microcom` or `picocom` on `/dev/ttyS1` read the same UART
  as the daemon, so every character went to one reader or the other and a line
  came out split between the terminal and the web console. The daemon now makes
  a pseudo-terminal for each node when it starts, with a stable symlink to it,
  and puts everything the node sends on it as well as in the web console. What
  is typed in a terminal on the device reaches the node, as typing in the web
  console does, so both show the same thing. Open `/dev/ttyNodeN` instead of
  `/dev/ttyS*`; the daemon's lock on the `ttyS*` ports stays, and means just
  that. A terminal program's own speed setting has no effect on it: the speed
  is the node's `uart_baud` setting. Nobody has to be reading: output that
  nobody takes is dropped and never holds up the node's other readers.
  One line per node in the log says where the device is.

### Fixed

- **The serial speed of a node was stored and never used.** `uart_baud` in a
  node's settings was kept and shown but every port was opened at 115200
  whatever it said. The port now opens at the stored speed (115200 when there
  is none) and follows a change as soon as it is made, without restarting the
  daemon or disconnecting the web console. A value that is not a standard rate
  (300 to 3000000, which includes 1500000) is now refused with a `400` that
  names the node and the rates, and nothing in that request is changed.
  `GET /api/bmc/nodes` shows it as `uart_baud`, `null` for the default.
- **`tpi about` showed `board ����` on a board whose information EEPROM was
  never programmed.** The serial number was already cleaned of padding; the
  model name was not, nor the hardware revision, which read as `v31.31.63` on
  an erased EEPROM. Both are now empty, as they are when the EEPROM cannot be
  read, and text that is noise in the middle is not shown either.

## [2.42.2] — 2026-11-01

### Fixed

- **A board with no SD card (or a card with no `firmware` folder) kept
  retrying the whole firmware check every two minutes and showed a warning
  for it.** The `SD card` source answered "`/mnt/sdcard/firmware` is not a
  directory" as an error, and any source error shortens the catalogue's cache
  from 30 minutes to 2 minutes and keeps it off the overlay, so a card-less
  board never kept a good catalogue across a reboot and the firmware page
  carried "SD card: This source returned nothing usable" for ever. A source
  on the card now reports nothing, and no error, when the card is not
  mounted (decided as `os_park` and the staging code decide it: the mount
  point has a different device from its parent) or when the card has no
  `firmware` folder. A card that is there and unreadable (`firmware` is a
  file, the folder will not open) is still an error, and so is a missing
  folder for a local source configured away from the card. So is a card the
  kernel sees (`/dev/mmcblk0`) that nothing has mounted, which now says "an SD
  card is inserted but not mounted (unsupported or damaged filesystem?)". A
  mount point that cannot be inspected at all is an error too, not "no card".
  The response shape is unchanged.
- **The message for parking an image with no card said "Insert one, or upload
  without parking", which is a dead end in the web interface.** It now says
  the image was not saved because no SD card is mounted (or, when the kernel
  sees a card that nothing mounted, that it is inserted but not mounted), and
  that installing directly is `tpi firmware upload` without `--park` or the
  interface's install option.
- **An image parked on the card did not appear in the catalogue for up to 30
  minutes.** A successful park now marks the cached catalogue stale, so the
  next `GET /firmware/available` starts a refresh. A fan-out already
  running when the park finishes cannot clear the mark, since it may have
  read the card before the image was there.
- **One hung firmware source discarded every other source's answer.** The
  catalogue refresh waited for all sources and was cut off as a whole after
  10 minutes, so a source that hung (a stuck `curl` under
  `tpi-selfupdate --list`) cost the fast sources their results too: nothing
  was cached or persisted and the page kept the old listing. Each source now
  has its own 360 s deadline (the slowest fan-out on record is on one
  of our boards, 2026-09-12, about 230 s). A source that overruns reports
  `timed out after 360 s` as its own error, and the others are cached and
  persisted as usual. The updater runs in its own process group; on the
  deadline the whole group (the script and its `curl`) is killed while the
  script is still unreaped, so hung downloads do not pile up on the board,
  and output is read until both pipes close or the deadline, so a `curl` that
  outlives its script cannot hold the check up either. A source whose
  blocking call never returned (a wedged read of a failing card) is skipped
  on the next check with "still busy from the previous check", rather than
  leaving another thread behind each time. When the only errors are such
  slow sources, or a card that is inserted but not mounted (which a retry in
  two minutes will not change), the retry waits 15 minutes instead of 2, so a
  slow but working board does not start its `curl`-heavy listings every few
  minutes against GitHub's 60 requests an hour. The 10-minute limit on the refresh as
  a whole stays as the outer guard.
- **Concurrent requests with nothing cached each started their own firmware
  check, and a park that landed as a check finished could go unnoticed.** A
  request that finds the catalogue empty now waits for the one refresh (it
  does not start another), and answers when it completes as before; if
  nothing arrives within 10 minutes it answers an empty list with
  `refreshing: true`. The stale mark and the check's result are now decided
  under the same lock.
- **`GET /api/bmc/info` (and `opt=get&type=info`) says whether an SD card is
  mounted.** The `SD card` entry in `storage` gains `mounted`, decided by the
  same mount-point test the park and staging code use (a mount point that
  cannot be inspected reads as not mounted). Before, a client could
  only guess, by noticing that the entry's sizes equalled the BMC's (`statvfs`
  on the empty `/mnt/sdcard` answers for the volume underneath). Additive: the
  `BMC` entry has no `mounted`, the `SD card` entry is present under the same
  rule as before, and its sizes are reported as before, so an older interface
  is unaffected. The sizes are not a statement about a card while `mounted` is
  false; read the new field instead.

## [2.42.1] — 2026-10-31

### Fixed

- **The settings-storage repair was never offered on a real board: the root
  device shows as `/dev/root`, which 2.42.0 did not resolve.** On the board
  the kernel mounts the read-only image itself, so `/proc/mounts` says
  `/dev/root /mnt/rom erofs ...` and `/dev/root` is not a device node.
  `GET /api/bmc/storage` therefore reported `backing: "unknown"`, and with it
  `repairable: false`, even on a board that had lost its settings. When the
  mount source of the read-only root is `/dev/root` (or is not a device node
  at all, as for a root that is the overlay), the kernel's own `root=` from
  `/proc/cmdline` is resolved instead: a `MAJOR:MINOR` such as `254:0` through
  `/sys/class/block/*/dev` (which names it `ubiblock0_1`), or a `/dev/<name>`
  as it stands. `ubiblock*` is `ubi` and `mmcblk*` is `mmc`, as before.
  Whatever cannot be resolved (`PARTUUID=`, `PARTLABEL=`, a device sysfs does
  not list, no `root=`) stays `unknown`, and an unknown backing still does not
  offer the repair.

## [2.42.0] — 2026-10-31

When the settings volume (the UBI volume `overlay`, mounted at
`/mnt/overlay`) cannot be mounted, `/sbin/preinit` does not stop: it boots on
a writable layer in RAM (`/tmp/safemode`). Every reboot is then a factory
reset (password `turing`, a new certificate) and nothing says so. The same
layer is used on purpose when KEY1 is held at power-on. A user hit it with a
volume that would not mount (a UBIFS journal that would not replay); what
fixed it was removing the volume with `ubirmvol /dev/ubi0 -N overlay` and
rebooting, so that preinit recreated it. A mount failure can be transient, so
a plain reboot is the first thing to try; removing the volume is for when it
fails again.

### Added

- **`GET /api/bmc/storage` says whether the board is keeping its settings.**
  It answers `{state, reason, detail, backing, repairable, repair_blocker}`.
  `state` is `persistent`, `temporary` or `unknown`, and it comes from
  `/proc/mounts`, which is the authority: `temporary` is an overlay on `/`
  whose upper directory is under `/tmp/safemode/`, `persistent` is an overlay
  with any other upper directory (normally `/mnt/overlay/upper`). `reason`,
  only when `temporary`, is `requested` (KEY1), `mount_failed`, or
  `unrecorded`. Firmware 2.46.0 and later write the reason to
  `/etc/safemode.reason` (line 1 `reason=...`, the rest free text, which is
  returned as `detail`, trimmed and cut to 8 KiB). KEY1 always wins: if the
  kernel command line contains `safemode` (a substring match, as preinit
  tests it), the reason is `requested` whatever the file says. Otherwise it
  is the file's, and when the file is missing or unreadable (older firmware),
  `unrecorded`. `backing` is
  `ubi` (the built-in flash), `mmc` (the SD card) or `unknown`, from the
  device under the read-only root.
- **`POST /api/bmc/storage/repair` removes the settings volume and reboots.**
  The body must be `{"confirm": true}` sent as `Content-Type:
  application/json` (400 without the confirmation, 415 for any other content
  type, which also stops a page on another origin from triggering it with a
  form). It runs `ubirmvol /dev/ubi0 -N overlay` (60 s at most) and answers
  202 `{"rebooting": true}`; about two seconds later it reboots the BMC the
  way `tpi reboot` does, and preinit creates a fresh volume on the way up.
  The removal and the reboot are one detached piece of work: a client that
  disconnects while `ubirmvol` runs does not leave a board with its volume
  gone and no reboot to recreate it. **This permanently erases what is on the
  volume**: network configuration, certificates, node names, application
  data. It is not being loaded now, but it cannot be recovered afterwards.
  Try a plain reboot first, since a mount failure can be transient. **It
  also reboots the BMC, which on a v2.4 board power-cycles the four compute
  modules.** The board comes back as a factory unit: password `turing`, a
  new certificate. Same authentication as the other mutating endpoints.
- **Repair is offered only where it is safe, and decided again on every
  request.** `repairable` is true only when the state is `temporary`, the
  reason is `mount_failed` or `unrecorded`, the backing is `ubi`, a volume
  named exactly `overlay` exists under `ubi0`, and nothing is mounted at
  `/mnt/overlay`. Otherwise `repair_blocker` says why in a sentence (KEY1 was
  held: reboot without it to use the saved settings; the settings are on the
  SD card; there is no volume to remove: reboot the BMC to recreate it), and
  `POST` answers 409 with the same sentence and runs nothing. A failed or
  timed-out `ubirmvol` is a 500 with what it printed, and nothing is
  rebooted. A second request while one is under way is refused; a refused
  request never counts as one.
- **The two storage endpoints answer on a board still on its factory password.**
  Everything else is still refused with 403 there. A board that could not
  mount its settings volume is always on the factory password, because every
  reboot is a factory reset, so the page that has to tell its owner so is the
  one the gate shows; making them set a password first would have them set
  one that is lost at the next reboot. `GET /api/bmc/storage` and `POST
  /api/bmc/storage/repair` (each for its own method only) are therefore let
  through the gate. They are still authenticated, and the repair is still
  refused with 409 unless the board's own facts say it is on offer. This
  opens nothing new: the stock firmware's sshd has `PermitRootLogin yes` and
  `PasswordAuthentication yes`, so `root` / `turing` already gives a root
  shell, and from it `ubirmvol`. If SSH is ever hardened, this exemption must
  be revisited.
- **The log says it at startup.** One warning when the board is on the
  temporary layer, with the reason, so it is in the log even if nobody opens
  the interface.

## [2.41.0] — 2026-10-31

The network page assumed the board's only bridge is `br0`. A user report on
Discord came from a board whose `/etc/network/interfaces` was split by hand
into `br-wan` (on ge0) and `br-lan` (on ge1), with no `br0`: the page showed
no address, every change failed with a 500, and `tpi info` printed "Unknown"
for the IP.

### Changed

- **The board's address is read from the primary interface, not from `br0`.**
  The primary interface is `br0` when it exists and has a global IPv4
  address (so a USB modem or a VPN holding the default route does not take the
  page away from the bridge it manages); otherwise the device of the IPv4
  default route, or, with no default route, the first up non-loopback
  interface with a global IPv4 address. Its address is the first global, non-alias one (a `br0:1` alias or
  a secondary address never wins over the main one). `GET
  /api/bmc/network/address` now reports it as `live.address` with the device
  name in the new `live.interface`, plus `interfaces`: every up, non-loopback
  interface with a global IPv4 address as `{name, addresses, mac,
  default_route}`, the default route's first. `tpi info` (and
  `/api/bmc?opt=info`) use the same interface for `ip` and `mac`, and fall
  back to the kernel's address list (as before) if `ip` is missing or the
  board has no global address yet. One reading of `ip` serves a whole `GET`,
  taken off the web workers.
- **`PUT /api/bmc/network/address` answers 409 when there is no `br0`.** The
  message lists what the board has ("This board has no br0 bridge (it has:
  br-wan, br-lan). ..."). Nothing is changed: no pending change, no
  `last_revert`. The view says so beforehand with `managed_interface` (`br0`)
  and `managed_interface_present`. The switch's apply and validate endpoints
  and the network restart (`ifdown br0 && ifup br0`) answer 409 the same way
  instead of failing one command at a time.
- **A hand-written `/etc/network/interfaces` is not replaced unless the
  request says so.** `PUT` answers 409 unless the body carries
  `"replace_hand_written": true`, for a file the daemon did not write
  (readable or not). The image's own default file counts as the daemon's: it
  is replaced without ceremony.
- **Other failures keep their 500, but the body is the daemon's own message**
  (the command that failed and what it printed), without the doubled "Failed
  to ..." wrapper, in the usual `{"response":[{"result": ...}]}` shape.
- **`last_revert` records why.** It gains `detail`, the error text of a
  failed apply (a plain sentence for a revert that was requested or not
  confirmed). It is cleared by a later successful apply and by a confirm; a
  failed apply used to stay in the view until the daemon restarted.
- **The `interfaces` file is read again when it changes.** The view re-reads
  and re-parses it whenever its modification time differs from the last read,
  and recomputes `file` and `configured`, so a file restored by hand over SSH
  is noticed without restarting the daemon. A change made between an apply and
  its confirmation is noticed at the confirmation.

### Fixed

- **A confirmed address change used to overwrite a hand-edited
  `/etc/network/interfaces` without keeping a copy.** Confirming rewrote the
  whole file with only `lo` and `br0`, so any other stanza (a second bridge,
  a VLAN, a `post-up` hook) was lost for good, and a file that could not be
  read was replaced just the same. Whenever the file was not written by the
  daemon, confirm now first copies it, byte for byte, to
  `/etc/network/interfaces.hand-written.<unix seconds>` in the same directory
  (a `-1`, `-2`, ... suffix if that name is taken, as on a board with no
  clock) and reports the path as `file_backup`. The newest five copies are
  kept. If the copy cannot be made, the file is not touched. The image's own
  default file is not kept: it is nobody's work.
- **A confirm whose file write failed no longer pretends it succeeded.** The
  copy and the write now happen before the change is committed, so a full or
  read-only overlay leaves the change pending (confirm it again, or the window
  puts the old address back) instead of leaving the new address live with
  nothing pending and a file that still says the old one.
- **An `interfaces` file that is not valid UTF-8, or cannot be read, is
  treated as hand-written.** It used to read as "no file", i.e. DHCP, and was
  replaced without the opt-in.

## [2.40.0] — 2026-10-15

### Changed

- **Flashing waits up to 15 s for the module's USB boot device, and names
  what is in the way when it does not appear.** It used to look at the bus
  once, a second after power-on, and give up with "Compute module's USB
  interface not found or supported". A module that enumerates slowly, or that
  fails high-speed enumeration and is retried by the kernel, was refused for
  that. It now looks every 250 ms. If nothing turns up the error says so for
  the node (numbered as users see it) and lists the other USB devices seen on
  the node's lines, root hubs excluded, with a hint that a device in the
  mini-PCIe slot of nodes 1 and 2 shares the USB pair used for flashing. On a
  board with a fanout hub a supported device on the wrong port is still
  reported as such. Found from a user report on Discord, where a Zigbee
  stick (`1a86:7523`) in node 2's slot kept an RK1 from enumerating.
- **A cancelled flash stops waiting at once, and a flash that never starts
  puts the node back.** The wait for the boot device honours the cancel
  token, so a cancel (or a client that gave up) no longer leaves a worker
  polling for up to 15 s against a restarted flash. When the device does not
  appear, the node is powered off and USB restored exactly as after any other
  failed flash, instead of staying powered in flashing mode while the error
  tells the user to retry; the original error is the one returned.

## [2.39.0] — 2026-10-15

### Added

- **A node can be flashed from an image on the SD card, by the path the card
  listing gives.** `opt=set&type=flash&node=<0..3>&sdcard=1&file=<path>` takes
  `file` as the path relative to the card that `GET /sdcard/files` returns,
  and it is confined to the card the way the listing is: an absolute path, a
  `..` that leaves the card, a symlink that points out of it, a missing file,
  a directory and an unmounted card are each refused with a 400 and a message
  saying which. It cannot be combined with `local` or a URL. Until now the
  listing offered paths that nothing could take back. `local` is unchanged
  (an absolute path, not confined, as `tpi flash --local` uses it); it is now
  documented as such, next to `sdcard`, in the OpenAPI document, which also
  describes the flash parameters for the first time. The firmware upgrade
  shares the same code and accepts `sdcard` too. A file on the card cannot
  be named under `os_upgrade/`, which an upgrade empties before it stages.
  `sha256` is now checked for `sdcard` and `local` flashes, as it is for
  uploads and URLs; before, it was accepted and ignored. `local=0` no longer
  counts as `local`, and a card file named `httpd.img` is no longer taken for
  a URL.

### Fixed

- **`skip_crc=false` skipped the CRC check.** The flag was read by whether the
  key was present, not by its value, so `skip_crc=false` and `skip_crc=0`
  turned verification off. The web interface has sent `skip_crc=false` on every
  flash since BMC-UI 3.25.0, so every node flash started from the web
  interface skipped the check. Now `skip_crc` skips only when it is present
  with an empty value or `1`, `true`, `yes`, `on` (any case), which keeps
  `tpi`'s key-only `skip_crc` working; `0`, `false`, `no`, `off` and an absent
  key verify; any other value is refused with 400 "Invalid `skip_crc` value".
  Reported by a user on Discord.

## [2.38.4] — 2026-10-06

### Fixed

- **After an upgrade the browser could keep running the old interface, and
  the page then broke: a password-change page, nodes shown as off, a failed
  upgrade flow, until the browser cache was cleared.** The daemon sent
  `index.html` with no cache instruction, so browsers guessed how long to
  keep it (a fraction of its age, hours or days) and never asked again. The
  old page then asked for script files the new firmware no longer has, and
  was answered with the web page itself instead of a script, which the
  browser refuses to run. Now `index.html` is always checked again (a cheap
  "unchanged" answer when it is), the built files under `/assets/` are kept
  for a year because their names change with their content, and a file under
  `/assets/` that does not exist answers 404 rather than the web page. Pages
  such as `/power-control` still open the interface on a reload, and the API
  is untouched. Reported by a reader on the Turing Pi Discord.

## [2.38.3] — 2026-09-23

### Fixed

- **A switch document with a VLAN name was refused by `validate` and by
  `PUT`, as "did not match any variant of untagged enum Proposal".** The
  same document with `names: {}` passed. Both endpoints accept either a
  preset or a whole document, and the type that says "either" is
  `#[serde(untagged)]`, which buffers the body before choosing; in the
  buffered form a map key `"50"` is a string that never becomes the `u16`
  the names table is keyed by — while a direct read of the struct converts
  it, which is why every unit test of the document passed. From the day
  names existed. Reported as
  [BMC-Firmware#59](https://github.com/excavador-turing/BMC-Firmware/issues/59)
  by a reader whose interface greyed out *Try it* and *Apply* and told him
  his board could not check a layout; reproduced on a board with the same
  document twice.

  Names are now read from their wire form — string keys, parsed here — so
  both paths agree, and a key that is not a VLAN id is refused by name
  rather than as "no variant matched". A test feeds a named document through
  `Proposal` and through the flattened `PUT` body; on the old code it fails
  with the reporter's exact message.

## [2.38.2] — 2026-09-22

### Fixed

- **A firmware source that could not be reached reported nothing rather
  than a failure.** `list_remote` read the updater's stdout and ignored how
  the process ended. `tpi-selfupdate --list` printed `{"releases":[]}` and
  exited 0 when it could not reach the source, putting the real reason on
  stderr where nothing read it -- so on a board with no resolver every
  remote source came back with no candidates and no error, and the firmware
  page rendered that as "nothing new". Reported from a 2.4 board on
  2026-09-22 as "checking github for updated firmware also fails silently",
  and reproduced on board B: with an empty `/etc/resolv.conf`, four sources,
  zero candidates, zero errors, and `curl: (6) Could not resolve host` on
  the updater's stderr.

  The exit status is now read **before** the output. The updater is fixed in
  firmware v2.36.0 to exit non-zero and print nothing; this is the other
  half, so the next script that fails cheerfully cannot put the page back to
  lying. A failure with nothing on stderr now names the exit code instead of
  saying "no output", which was the only sentence the page had to show.

## [2.38.1] — 2026-09-22

### Fixed

- **A static address lost its resolvers at every reboot, and `ifup br0`
  failed at every boot.** The `up` hook 2.38.0 wrote into
  `/etc/network/interfaces` carried a literal `#` -- the `# br0` tag udhcpc
  uses on resolv.conf lines -- and ifupdown-ng reads `#` anywhere on a line
  as the start of a comment. The hook was cut off mid-string, `/bin/sh`
  refused the unterminated quote, and `ifup` exited 1 for `br0`. The address
  was already on the bridge by then, so the board came up reachable, with an
  empty `/etc/resolv.conf` (a symlink into tmpfs, fresh every boot) and a
  clock that could not resolve its server. Reported from a 2.4 board on
  2026-09-22 by the reader whose report shaped 2.38.0; he had found the
  workaround of writing a regular `resolv.conf` into the overlay by hand.

  The hook now spells the hash as `\043`, which busybox printf turns back
  into `#`; the file it writes is byte-for-byte what it was meant to be, and
  udhcpc's filter still recognises the lines as its own. Measured on board
  B: the old hook fails with "unterminated quoted string", the new one
  writes the file and `ifup` exits 0.

  **Boards that 2.38.0 already wrote are repaired at the first start of this
  daemon**: a file this daemon wrote that is not what this version renders
  is rewritten (same document, corrected hook), and a static address whose
  resolvers are missing from `/etc/resolv.conf` gets them written then --
  bmcd starts after the network does, so this is exactly the moment the
  failed hook left empty. A file written by hand is never touched.

## [2.38.0] — 2026-09-21

### Added

- **The board's own address, applied then confirmed at the new address.**
  `GET/PUT /api/bmc/network/address`, `POST .../confirm`, `.../revert`,
  `.../validate`, `GET .../limits`. One document -- `{"mode":"dhcp"}` or
  `{"mode":"static","address","prefix","gateway","dns","search"}` -- the
  same shape as the switch and for the same reason: the address is how you
  reach the page you change it from. `PUT` answers **202**; the address goes
  on the bridge, a window runs (30 s by default, 10-300), and unless a
  confirmation reaches the daemon **at the new address** the previous one is
  put back and `last_revert` says why. A confirmation from the board itself
  never used the address and is refused with 403. Only a confirmed document
  is written to `/etc/network/interfaces` -- the same v2.1 stanza the image
  ships and `S00dsa` migrates, so the boot path needs nothing new.

  **The bridge is never brought down.** `ifdown br0` would take the compute
  modules' ports out of the bridge with it; the address is changed with `ip`
  on a bridge that stays up, and udhcpc is stopped (it releases and flushes
  on SIGTERM, which is what `-R` is for) or started the way `ifup` starts it.
  The resolvers for a static address go into `/etc/resolv.conf` at apply, and
  as an `up` hook in the stanza at boot -- this image has no resolvconf.

  The board refuses what could never be reached: a gateway off the subnet,
  the network or broadcast address, a prefix outside /8-/30. It warns, and
  applies, what is merely unwise: no gateway, no resolver (so `pool.ntp.org`
  never resolves). `GET` reports `running`, `configured` (what a reboot comes
  back to), `live` (what the bridge actually has), and whether the file was
  written by this daemon, by hand, or could not be read.

  Asked for from the Discord on 2026-09-21 by a user who had set up the Split
  layout and then had to change the BMC's address over SSH.

- **`GET ?type=ntp` says what chrony thinks of each source.** `sources`: one
  entry per source from `chronyc -c sources` -- `selected`, `combined`,
  `excluded`, `unreachable`, `falseticker` or `too_variable`, stratum, how
  many of the last eight polls answered, the last offset, and whether it is
  one of the servers configured through this daemon. Every field is chrony's
  own column. "Not synchronised" alone sent a user to Discord with nothing
  to act on; chrony always knows why.

## [v2.37.0] — 2026-09-20

### Security

- **A board still on its factory password can do exactly one thing.** Every
  board leaves the factory as `root` / `turing` — printed in the quick-start
  guide, identical on every board ever sold, on a project whose own front page
  says a board should not face the internet. Upstream has had an issue open
  about it since 2023.

  Until it is changed, `/api/bmc` answers **403 to everything** except
  `/authenticate`, `/access` and `/access/password`, with a
  `application/problem+json` body saying why. Not a banner: a banner is a
  thing people close.

  **The test is the factory password, not the first login.** `root`'s hash is
  asked whether it still verifies the word `turing`, of `/etc/shadow` itself,
  cached against that file's modification time. Never a flag. A board whose
  password was changed over SSH before anyone opened the interface is never
  asked; a board reset to factory defaults is asked again, because it is a
  factory board again. A change made by anything — this daemon, `passwd`, an
  editor — is noticed on the next request, with no restart.

  **Loopback is exempt, because refusing it would protect nothing.** Anyone
  with a shell on the board is already root on it — they can read
  `/etc/shadow`, run `chpasswd`, or stop the daemon. The threat this gate
  exists for is a stranger who can reach port 443 on the management LAN, and
  that stranger is not on loopback. What the exemption buys is the on-board
  `tpi` working on a board that has not been set up; it is the only thing left
  that relies on the bypass at all. `tpi` pointed at a factory board from
  another machine is over the network, is gated, and says so.

  *(An earlier draft of this entry justified the exemption by the first-boot
  promotion check. That was wrong: `/metrics` is a separate plain-HTTP
  listener and `S99postupdate` does not pass through `/api/bmc` at all.
  Corrected rather than deleted — a security exemption with a reason that does
  not hold is worse than one with a thin reason.)*

  A wrong password on a factory board is still answered as a wrong password.
  Saying "this board is on its factory password" to a failed login would
  confirm the account name to somebody guessing.

  The fleet is gated too: a gateway vouching for a person says nothing about
  whether the board has been set up.

  `GET /api/bmc/access` gains **`factory_password`**, so the interface can
  decide what to render before it asks for anything else. An interface that
  learned its state from the 403s it collected would show a broken page first
  and the explanation second.

- **A confirmation sent from the board itself is refused.** `POST
  /api/bmc/network/switch/confirm` answers **403** to a request that arrived
  over loopback, and says why:

  > A confirmation has to arrive over the network you just changed; that is
  > what it proves. This one came from the board itself, which proves
  > nothing. Confirm from the interface, or from `tpi` on another machine.

  The whole design of apply-then-confirm rests on where the confirmation came
  from: after an apply the old path no longer exists, so a request that
  reaches the daemon came through the new configuration. A request over
  loopback crossed no switch port. It proves nothing, and it made the change
  permanent anyway — which is to say the one protection against locking
  yourself out had a hole in it that could be walked through by accident,
  from a console, by somebody being careful.

  Found on hardware, not by reading. On 2026-09-20 a document reasoned to be
  equivalent to Flat was applied to one of our boards and confirmed from the
  board's own ssh session; the board's owner lost the interface, and the window that
  exists for exactly that case never ran, because the confirmation had
  already arrived.

  Apply and revert stay open to loopback. Applying is how a board is recovered
  from its console, and reverting is the safe direction — it puts back a
  configuration that was proved once already. Only the step that makes a
  change permanent has to have come from somewhere.

### Added

- **VLANs can be given names.** An optional `names` map on the switch
  document, VLAN id to a word of up to 32 characters, carried and persisted
  with the rest of it.

  It reaches the hardware nowhere: two documents differing only in their names
  plan no commands at all. It exists because a table of numbers is not a
  layout anybody can read a year later, and because the alternative — a name
  file beside the document — is a second thing to keep in step with the first,
  which would drift the first time somebody applied a preset.

  `Trunk` names its own two VLANs `management` and `nodes`, because those are
  the numbers the operator chose and has to match on the router. `Flat` and
  `Split` name nothing: Split's identifiers never leave the board, so putting
  them on a page would be showing somebody two numbers they can do nothing
  with.

  A name is checked for being a name — not blank, not longer than 32
  characters, no control characters, and not attached to a reserved VLAN id —
  and for nothing else. Naming a VLAN nobody is in yet is allowed: people name
  a layout while they are building it.

### Added

- **Applying a switch configuration, and being able to undo it.** The rest of
  the switch work: `GET` and `PUT /api/bmc/network/switch`, and
  `POST .../confirm` and `.../revert`.

  A change is applied on approval and kept on proof. `PUT` answers **202**,
  not 200: the configuration is on the switch but it is not yours to keep yet.
  Confirm within the window, or the board puts the previous one back by
  itself and records why, so the interface can say *your change at 12:03 was
  reverted because it was not confirmed*.

  **The confirmation must arrive on a new connection, and that is the whole
  proof.** After an apply the old path no longer exists, so any authenticated
  request that reaches the daemon came through the new configuration. Nothing
  else needs checking.

  **The window does not start when the apply returns.** It starts when the
  uplink carrying the BMC's VLAN reports forwarding. Spanning tree holds a
  port in listening and learning for its own forwarding delay first — 30
  seconds by default — so a window counted from the apply would expire before
  anybody could confirm a correct Trunk change, and would revert every one of
  them. The default window is 30 seconds and may be set per apply between 10
  and 300.

  **Only a confirmed document is ever written.** A reboot in the middle of an
  unconfirmed change finds the previous one in `/etc/bmcd/switch.json`,
  because the pending one was never persisted.

  **Safe mode skips applying, not reading.** Holding KEY1 at power-on puts
  `safemode` on the kernel command line, which `preinit` already reads; the
  daemon reads it the same way and leaves the switch alone. That is the last
  exit from a configuration that was reachable when it was confirmed and has
  since stopped being, because a cable moved or the router changed.

  The commands are planned as a list and then run, so the part most likely to
  be wrong — the order — is a pure function with tests. Filtering is enabled
  after the VLANs exist and disabled before they are removed, because a bridge
  filtering with no VLANs forwards nothing.


### Added

- **The switch as one document, and the rules the board refuses.** The model
  half of the most-asked feature on the public roadmap. Two read-only
  endpoints come with it: `GET /api/bmc/network/switch/presets` and
  `POST /api/bmc/network/switch/validate`.

  The configuration is **one object naming all seven ports** — four modules,
  the BMC's own port, and both uplinks — rather than a set of calls. Partial
  application is how a board strands itself: six `bridge vlan` calls where the
  fourth fails leave a switch in a state nobody designed. One document is
  applied as one operation, and rollback is then "apply the previous
  document".

  Three presets. **Flat** is one bridge with filtering off, how a board ships
  and the reset target. **Split** is two groups that never meet, the BMC out
  of one uplink and the modules out of the other, with nothing tagged, so the
  other end needs no VLAN configuration at all. **Trunk** is one cable
  carrying both, tagged, with the second uplink redundant under spanning tree
  by default.

  **The board expands its own presets.** A client that expanded `Split` itself
  would eventually disagree with the board about what `Split` means, and that
  disagreement shows up as a board nobody can reach.

  Five refusals, each one a lockout rather than a preference:

  - the BMC's own port in no untagged VLAN
  - the BMC's own port alone in its VLAN
  - a BMC VLAN that no uplink carries, so the board answers only to the
    modules it is meant to administer
  - a tagged BMC port, which its network stack cannot read
  - two uplinks sharing a VLAN with spanning tree off, which is a loop

  Everything else is a warning with the port it is about, so an interface can
  say what is odd without refusing it.

  Nothing here applies anything to hardware. The apply, the confirm window and
  persistence are separate and deliberately cannot be reached from this model.


### Fixed

- **A certificate naming the board by its real DNS name is no longer
  refused.** The name check compared the certificate against the board's own
  idea of what it is called, which on a real board is not what its certificate
  says.

  Found on one of our boards while running the install gate. The board knows
  itself as `bmc-2`. Its DHCP search domain is `example.internal`. The
  certificate its own authority issued names `bmc-2.example.lan`. Three
  different answers to "what is this board called", none of them wrong, and
  only one of them written anywhere the board can read. That certificate was
  accepted only because it happens to carry an IP address as well.

  A certificate naming just an FQDN — which is what `step ca certificate
  bmc.lan` produces, and what the people who asked for this feature will have
  — would have been refused.

  So the check now also asks the question a browser actually asks. A browser
  does not compare a certificate against the board's idea of its own name; it
  compares it against the name the operator typed, having resolved that name
  to the board. A name that resolves to one of this board's addresses is a
  name someone can reach it by.

  Bounded at two seconds per name, and failure is simply "no match", so a
  board whose DNS is down behaves exactly as it did before. Wildcards and
  address literals are never looked up.


### Security

- **The password validator no longer logs a hash of what was typed.** It
  logged `crypt(password, hash)` at debug level on every attempt. For a
  correct password that is the stored hash, which is only as secret as
  `/etc/shadow`. For a wrong one it is a hash of whatever was typed — and what
  people type into the wrong login box is usually a password that is correct
  somewhere else. A log file is far easier to read than `/etc/shadow`, and the
  board's logs are collected.

  It was scaffolding for a four-line function that has tests.


### Added

- **Install your own certificate and key, from the interface or the API.**
  `GET`, `PUT` and `DELETE` on `/api/bmc/tls/certificate`. For anyone running
  their own CA — the request came twice from people running step-ca — who
  wants a board that a browser trusting that CA opens without a warning, and
  a serial console that works, since a click-through exception does not cover
  the console's WebSocket.

  Before this the only way to put such a certificate on a board was to copy
  two files over SSH.

  Everything is checked before anything is written, because a board given a
  certificate it cannot serve may be a board nobody can reach to correct it.
  The key must belong to the certificate; the certificate must be valid now;
  it must permit server authentication, where it says anything about purpose
  at all; and it must name this board. A certificate naming some other host is
  refused with both name lists in the reason, rather than installed for a
  browser to reject later.

  The key travels in a JSON body on its own path, never a query string. The
  legacy dispatcher writes every `opt=set` call to the audit log in full, so a
  key routed through it would be recorded in clear. What is logged is the
  action, the actor, the subject and the expiry.

  `DELETE` removes the pair and has the board issue its own, so it is never
  left without one.

### Changed

- **The certificate is no longer fixed at startup.** It lives behind a lock
  and is chosen per connection through OpenSSL's servername callback, so
  installing one takes effect on the next connection with no restart — and
  the session that sent it survives to read the answer.

  The callback is SNI's, and a BMC is normally reached by address, which sends
  no SNI. OpenSSL runs the callback for those handshakes too, and there is a
  test that connects with server-name indication switched off and asserts it
  is served the certificate installed a moment earlier. Without that, every
  board would keep serving its startup certificate while the API reported the
  new one.

- **`bmcd_tls_certificate_info` gains a `source` label**, `self-signed` or
  `installed`, read from the issuer rather than from any record of how the
  file was written. It decides whether the board renews the certificate on its
  own, so an expiry alert means something different for each.

## [2.36.3] — 2026-09-12

### Added

- **`/metrics` now reports the USB multiplexer, including which module is
  armed for USB boot.** Two families: `bmcd_node_usb_boot_armed`, one sample
  per module, and `bmcd_usb_config`, which names the node, mode, route and bus
  type of the persisted configuration.

  `tpi flash` and `tpi advanced msd` leave the configuration at
  `Flashing(NodeN, …)`. The daemon persists that and re-applies it on every
  start, which asserts that module's USB-boot pin and stops it booting from
  its own eMMC. The module keeps running, because it is already booted — so
  the fault appears at its **next** reboot, possibly weeks later, and then it
  comes up in the USB loader instead of its operating system.

  From outside, that module is indistinguishable from dead hardware: nothing
  at all on the serial console, not even a bootloader banner, because the
  loader does not use the console; nothing on the network; and the BMC
  reporting its rail on. `tpi usb status` could not separate the two either,
  because it prints the same route for `UsbA` and `Flashing`. The only readout
  that named the mode was a line in the daemon's own log.

  Measured on one of our nodes, 2026-09-12: twenty minutes spent on a module
  that looked dead, with the fact that explained it sitting unexported in the
  daemon's database. `bmcd_node_usb_boot_armed{node="node2"} 1` would have answered it
  in one query, and a rule on fifteen minutes of it pages the operator who
  armed it while they still remember doing so.

  The armed family is four samples rather than one because a single
  "which node" gauge cannot express *none*, and none is the normal state it
  exists to assert.

### Changed

- `UsbConfig::parts()` is now the single mapping from a stored configuration
  to `(node, mode, route)`. The `type=usb` response and the metrics exposition
  share it, so a board cannot report one thing through the API and another on
  a dashboard.

## [2.36.2] — 2026-09-12

### Fixed

- **The board refused every attempt to resume a TLS session, fatally.** This
  is the intermittent fleet console failure: a serial console or an API call
  through the gateway would occasionally fail outright, on both boards,
  with nothing in the daemon's log and the board perfectly healthy either
  side of it.

  Envoy keeps one TLS session per upstream cluster and offers it on the next
  connection it opens. Measured on the gateway, a third of all new upstream
  connections to the two boards died this way — 8 of 28 to one, 19 of 45 to
  the other — while every connection taken from the pool was fine, which is
  what made it look random from a browser. Reproduced deterministically from
  a pod on the gateway's own node: 30 fresh connections all succeeded, and 30
  that offered back a saved session all failed with `tlsv1 alert internal
  error`.

  OpenSSL will not resume a session on a server that asks for client
  certificates unless the context carries a session id context, and the
  refusal is not a quiet cache miss — it is `internal_error`, fatal, sent
  before a byte of HTTP is exchanged. The error, `ssl_get_prev_session:
  session id context uninitialized`, is raised on the server, which never
  logged it; the client sees only an alert it cannot explain.

  So the fault arrived with client certificates in 2.30.0 and was invisible
  from the daemon's side for six releases.

  The acceptor now sets a session id context, derived from the client CA so
  that a board whose trust anchor is replaced will not resume a session
  authenticated under the old one. There is a test that performs two real
  handshakes against the real acceptor and offers the first session back; it
  fails on 2.36.1 with the OpenSSL error above.

## [2.36.1] — 2026-09-12

### Fixed

- **Every refusal from the new access endpoints answered 500.** Measured on
  one of our boards within the hour of flashing v2.28.0: "the current password
  is wrong" and "the new password is too short" both came back `500 Internal Server
  Error`, which tells a client the board is broken rather than that the
  request was — and 500 is the canonical retryable status, so a client is
  being invited to retry an answer that will never change.

  `impl ResponseError for LegacyResponse {}` was empty, so actix's default
  status applied to everything. That was invisible until now because handlers
  reached through the legacy dispatcher come back as a `LegacyResponse`
  rendered by `Responder`, which has always honoured the carried status;
  `api::access` is the first to return one as an `Err` directly to actix.

  It now reports the status it was built with and renders through the same
  conversion the success path uses, so a refusal has one shape wherever it
  came from. The guards themselves were correct throughout — the right
  requests were refused with the right messages, with the wrong number on
  them.

## [2.36.0] — 2026-09-12

### Added

- **Who may reach this board, from the interface that asks for the password**.
  Both halves of this board's access control used to live only on
  its filesystem and arrive over SSH: the local password through `passwd` on a
  console, the client CA through a script in another repository. Nothing in
  the web interface could answer "who can get in", and the one interface that
  demands a password every time could not change it.

  `GET /api/bmc/access` now answers with the local account, the trust anchor
  for proxied identity if one is in effect — subject, issuer, expiry and a
  SHA-256 fingerprint to compare against the proxy's — the header an identity
  is read from and which of config/override/default chose it, and **how the
  asking request was itself authenticated**. A page can now say "you are here
  as you@example.com, vouched for by the gateway" rather than guess.

  `POST /api/bmc/access/password` changes a local password, and
  `PUT`/`DELETE /api/bmc/access/client-ca` set and remove the trust anchor.

  **Not through the legacy dispatcher, and that is the point.** Every
  `opt=set` call is written to the audit log with its whole query string, so a
  password routed that way would be recorded in clear in `bmcd.<date>.log` and
  in remote syslog once that lands. These take a JSON body and log the
  action and the actor, never the secret.

  The rules each exist because of a specific way this could go wrong:

  - **The current password is required, including from an operator a proxy
    vouched for.** A certificate proves the gateway trusts you; it does not
    prove you hold this board's console, and a change made without the old
    password is a lockout anyone with a live session can perform.
  - **Twelve characters, counted as characters.** A passphrase is not shorter
    because it is written in Cyrillic, and `BanPatrol` slows an online guess
    but does nothing for a stolen `/etc/shadow`.
  - **A wrong password and an account that does not exist get the same
    refusal**, so this cannot be used to enumerate accounts.
  - **`chpasswd`, with the pair on stdin.** Not a shell and not a command
    line: this daemon runs as root, and a password in `argv` is in `ps` for
    anyone on the box.
  - **A CA bundle is loaded the way the TLS acceptor will load it, before it
    is stored.** A bundle that cannot be loaded makes the daemon fail to
    *start* — which is exactly why `client_ca` was never safe to ship in a
    default `config.yaml` — so it must never reach the disk.
  - **Removing the CA is refused when the caller is authenticated by it.**
    That request ends its own session, through the proxy it is asking
    through. Do it from the board's own interface, with a password.

  **The daemon does not rewrite `config.yaml`.** That file is the operator's,
  it carries comments, and the daemon reads it with a crate that has no
  writer. So the interface owns two small files instead — the bundle itself at
  a fixed path, and a JSON sidecar for the header name — and `config.yaml`
  still wins wherever it speaks. Where it pinned a value, these endpoints
  refuse to touch it and say so.

  A consequence worth having: `client_ca` now falls back to that fixed path
  **when the file exists**, so a board whose anchor was removed comes back up
  instead of refusing to start.

## [2.35.0] — 2026-09-12

### Fixed

- **The board could stop checking for firmware, for ever**. The
  Firmware page said *checking the sources now* and never stopped, with
  **Check now** disabled beside it, and no later refresh could start. Only
  restarting the daemon cleared it. Opening the Firmware tab on a board whose
  cached listing had aged out was enough to trigger it; one of our boards sat that way
  for three and a half hours on 2026-09-11 with `refreshing: true`, the timestamp
  frozen, and no fan-out process running at all.

  The claim that says "a refresh is running" was an `AtomicBool`, taken before
  the work and released by a `Drop` guard. That is correct for a panic and
  wrong for everything else: a task dropped before its first poll constructs
  no guard, and a blocking join that never returns never drops one.

  It is a deadline now, and a deadline cannot be lost — the claim expires
  whether or not anything is left to release it. Three things release it and
  it takes all three: the guard for a panic, a `tokio::time::timeout` around
  the fan-out for a blocking join that never returns, and the deadline for the
  case where neither of the other two exists. The dedup that stops "check now"
  turning four sources into twelve requests is kept as a compare-exchange.

  The bound is ten minutes. Not a guess at the work: the fan-out was 74–78 s
  when first measured, and on 2026-09-12 took 75–100 s on board A and about
  230 s on board B. It is how long a *lost* refresh may block every future one.

### Added

- **The firmware listing survives a reboot**, at
  `/mnt/overlay/firmware-catalog.json`. Asking four sources takes between 75
  and 230 seconds and spends GitHub's unauthenticated quota of sixty an hour
  four at a time, and all of it used to be thrown away by every reboot — so
  the first person to open the Firmware page after an upgrade, the person most
  likely to be looking, paid for the lot.

  It sits beside `firmware-sources.json` and on the overlay for the same
  reason: both firmware images mount it, so it survives an A/B promotion. The
  board answers from it at once and refreshes behind that answer. The age it
  reports comes from the timestamp inside the file rather than the file's
  mtime, because what a reader needs is when the *sources* were asked, and an
  age that parses to something absurd is clamped to a day.

  **It is written only when the offering changes.** The overlay is NAND and
  UBI reports five free eraseblocks of 2040 on the reference board; a listing
  rewritten every half hour would be thousands of writes a year for bytes that
  change when somebody publishes a release. The comparison is on what the
  sources offer, not the whole record, because the timestamp moves every time.

  Only a complete answer is stored: a fan-out where one source errored is good
  enough to show, because the page renders the error, and not good enough to
  become the listing a board boots with.

## [2.34.0] — 2026-09-11

### Added

- **`opt=get&type=sdcard_files`, also `GET /api/bmc/sdcard/files`: what is on
  the microSD card**. Name, size, modified time, and whether each
  entry could be written to a compute module.

  `tpi flash --local` already reads an image off this card, and it is the only
  sane way to write a multi-gigabyte image to a module: the browser is not in
  the path, the bytes do not cross the network twice, and an interrupted
  upload does not mean starting over. What was missing was any way to see what
  is there — so an operator had to know the path and type it, for the most
  destructive thing this board does.

  A non-candidate is **listed, not hidden**, with the reason: a 10-byte
  `.img` says it is most likely a truncated download, and a `.tpu` says it is
  BMC firmware and belongs on the firmware page. Hiding them makes an operator
  who cannot find the file they just copied conclude the page is broken.

  The verdict is from the name and the size only. Nothing opens a file:
  deciding by content means reading the head of every entry on every listing,
  and what actually protects a flash is the checksum the operator compares.

### Security

- **Every path is confined to the card, in one function with its own tests.**
  A listing that accepts `../..` is a directory browser rooted at `/` on a
  device that can reflash four computers — and the same resolver will serve
  rename and delete later, so it is worth getting right once.

  The root and the target are both canonicalised and compared, so `a/../../etc`
  and a **symlink** pointing off the card are caught by the same rule rather
  than by a check written against the text of the request. A leading `/` is
  stripped rather than honoured. A path that does not exist answers "not
  found", never "outside", because saying "outside" for a typo tells a client
  something about the filesystem it did not earn.

## [2.33.0] — 2026-09-11

### Fixed

- **A node's USB bus number is not part of its identity, and pinning it
  refused every flash.** The port check added to stop a flash of node 2
  writing node 1 compared the whole path — bus included — against a bus
  hardcoded to 1. It is not a constant. This board pairs an OHCI and an EHCI
  controller as companions for the same physical ports, so the bus a device
  lands on is decided by its **speed**: the same hub port is `1-1.2` for a
  full-speed device and `2-1.2` for a high-speed one.

  A Rockchip in maskrom is high-speed. So every RK1 the daemon was asked to
  flash or expose as mass storage was refused with

  ```
  node 2 requested on 1-1.2; found Rockusb on 2-1.2 instead
  ```

  about a module that was entirely healthy. Found on one of our boards on 2026-09-11
  while trying to recover a node that would not boot.

  The comparison is now on the port chain alone, which is the part that says
  which module this is. Anything downstream that has to match a sysfs path —
  finding the block device behind a module — is handed the path of the device
  that actually answered, so it carries the bus the kernel really used rather
  than a guess.

  Two tests pin it: the same hub port resolves to the same node on either bus,
  and no two nodes share a port chain once the bus is out of the comparison.

## [2.32.0] — 2026-09-11

### Added

- **`/metrics` reports when the certificate the listener is serving expires**,
  as `bmcd_tls_certificate_expiry_timestamp_seconds`, alongside
  `bmcd_tls_certificate_info{key="ecdsa-p384"}` naming the key it is built on.

  This exists because a board served a certificate that had
  expired more than a year earlier and nothing anywhere said so. A number a
  scrape can alert on is the difference between that and a calendar reminder
  somebody stops reading. The key label is the first thing anyone reaches for
  when a client refuses to negotiate.

  Both are read from the certificate the daemon actually loaded, at start, so
  `/metrics` cannot disagree with the listener about which certificate is in
  use — replacing the file without restarting is exactly when a fresh read
  would describe something that is not being served.

  A daemon that cannot make sense of the date reports **no series at all**
  rather than a zero, because a zero reads as 1970 and would fire every
  expiry rule ever written against it.

  Nothing here is secret: every byte of it is sent to each client during the
  handshake.

### Confirmed

- **Every key an operator might install is served**, over TLS 1.3 and 1.2
  alike: RSA, EC P-256, P-384 and P-521, and Ed25519. This was already true
  and is now a test that performs a real handshake per key type against the
  real acceptor, so it covers the cipher list and the signature algorithms
  rather than only PEM parsing. The estate rule is P-384, cert-manager will
  mint Ed25519 on request, and a certificate from a public CA is usually
  still RSA — a daemon quietly serving only some of those fails at renewal
  time, which is the worst moment to find out.

## [2.31.0] — 2026-09-11

### Changed

- **The daemon offers TLS 1.3, with 1.2 as the fallback.** The acceptor was
  built from Mozilla's version 4 intermediate profile, which pins the maximum
  protocol version to TLS 1.2; the board's OpenSSL is 3.5.7 and was capable of
  1.3 all along. The v5 profile is 1.2 and 1.3 together, so no client loses
  anything.

  This is not a modernisation. A TLS-1.2-only server changes what a client has
  to send: under 1.2 the client's `supported_groups` extension constrains the
  curve of the SERVER's certificate as well as the key exchange (RFC 4492
  §5.1). A client whose curve list stops at P-256 — which is Envoy's default —
  cannot use a P-384 certificate and gets `handshake_failure`. Every
  certificate in the estate this daemon runs in is P-384.

  What that looked like: a proxy holding a valid client certificate, failing
  every handshake, while the page in front of it drew perfectly and every board
  card said the board did not answer. The only trace was the proxy's own
  `ssl.connection_error` counter.

  Two tests cover it, and both were confirmed to fail without the change:
  `the_acceptor_offers_tls13_and_still_falls_back_to_tls12`, and
  `a_client_with_envoys_default_curves_can_reach_a_p384_certificate`, which
  also asserts that the same client pinned to TLS 1.2 still cannot get in — so
  the test cannot quietly stop proving anything.

## [2.30.0] — 2026-09-11

### Added

- **A proxy holding a certificate from a trusted CA can name the human it
  authenticated.** `tls.client_ca` turns it on; absent, which is what a board
  ships with, nothing changes and the header below is never read. This is the
  daemon's half and the reason a fleet interface can be exposed while
  a board cannot.
- `tls.identity_header`, default `x-forwarded-email`: which header names that
  human. Believed **only** on a connection that presented a certificate this
  daemon verified. Without one it is ordinary attacker-controlled input —
  anybody on the management LAN can set a header — so the certificate is what
  makes it mean anything, and the two are useless apart.

### Notes

- A certificate authorises nothing by itself. It only makes the header worth
  reading; a trusted proxy that names nobody falls through to ordinary token
  authentication, and a blank name is treated as a misconfiguration rather
  than an anonymous login.
- Client certificates are requested but not required, so a browser on the
  management LAN still reaches the login page. That is the break-glass path
  and it is deliberately untouched.
- Audited as `<user> (mtls)`, so a fleet-initiated action names the operator
  rather than the proxy.

## [2.29.0] — 2026-09-10

### Added

- **`bmcd_firmware_last_promotion_timestamp_seconds`**. The counter
  beside it says how often the health gate reached a verdict; this says when
  the last one was, which is what an alert on "no promotion since" and a
  Grafana annotation beside a memory graph both need. The ticket asked for
  both families and only the counter had shipped.

  **It is absent rather than wrong when it cannot be trusted.** The gate writes
  whatever busybox `date` printed, and that is the board's own clock — a BMC
  that has just come up may not have reached chrony, so the instant can be well
  before the real one. The HELP text says so. And only `UTC` is accepted:
  chrono parses `%Z` as a token and cannot apply an offset, so reading any
  other zone as UTC would publish an instant that is confidently wrong and
  looks perfectly healthy. A missing gauge is a nuisance; a plausible wrong one
  is a trap.

  Three tests. One pins the exact format the gate produces, since parsing it is
  the whole feature. One refuses a non-UTC zone. One keeps garbage absent
  rather than letting it become a 1970 timestamp that reads as a real event.

### Changed

- The fan-out doc comment said 16 s; measured twice on the board on 2026-09-09
  at **74 s and 78 s**, and once at 140 s the following day. Both figures are
  now recorded with which one no longer holds. It is not cosmetic: `tpi` 1.5.0
  was written believing a re-poll was quick.

## [2.28.0] — 2026-09-09

### Added

- **Every read operation now describes what it answers with**. Ten
  handlers built their response with `json!` from several sources, so there
  was no type to derive a schema from and the document said only "not
  described here". `UNTYPED` is now empty.

  The shapes are **reconstructions, not designs**: every field is what the
  handler already sent, under the name it already used. A rename would break
  `tpi` and the web interface for no gain. Where a shape is odd the oddity is
  preserved and explained — `power`, `usb` and `sdcard` answer a one-element
  array, which is upstream's convention, and the document says so rather than
  claiming an object a client cannot index.

  Two details worth having in writing. `sdcard`'s used-bytes field is `use` on
  the wire, because that is what upstream sent, and `use` is a Rust keyword —
  so the field is renamed, and a test asserts the wire name rather than the
  Rust one. And `power` reports strings, not booleans, because a rail the
  daemon cannot read is `"Unknown"`; a boolean schema would generate a client
  that cannot represent the third case.

  Four new contract tests, in the style of the six from 2.25.0. Proven by
  removing the `use` rename: the fixture fails saying it no longer exercises
  what it was written for.

### Fixed

- **A caller's mistake answers 400, not 500**. Naming a cooling
  device that does not exist, or a step above the fan's maximum, is a client
  error, and the board answered as though it had failed.

  It matters because `problem+json` exists so a generated client can branch on
  `status`, and 500 is the canonical retryable one — so a client told 500 for
  "that device does not exist" retries forever against an answer that cannot
  change.

  Decided by downcasting a typed `CoolingRequestError`, not by matching on the
  message: the message is for a person and would take the status with it the
  first time somebody reworded it. The handlers wrap with `.context(...)`, so
  the check is against the root cause, and there is a test for exactly that.

### Changed

- `schemars` derives reach eleven more types. The release binary is
  **13,024,808 bytes**, up from 12,938,240 measured at 2.26.0 — about 86 KB
  across both this release and 2.27.0's removals, which were not measured
  separately. A quarter of a percent of the rootfs.

## [2.27.0] — 2026-09-09

### Changed

- **`/metrics` moved to its own listener: port 9110, plain HTTP, no
  credential**. It used to sit on `:443` beside the API and the web
  interface, behind TLS and a token of its own.

  The token existed for one reason — so that a credential in a scrape config
  could not also reach `/api/bmc` and power four compute modules off. On a
  listener that serves nothing but `/metrics` there is nothing else to reach.
  The property is kept and the mechanism is a port instead of a secret, which
  is one fewer thing to mint, store, rotate and leak.

  The TLS was always scraped with verification disabled, because the board's
  certificate is expired and carries no SAN, so nothing could verify it.
  Unverified TLS is a handshake per scrape on a Cortex-A7 in exchange for
  nothing. What protects the endpoint is the network, and the listener binds
  the same `host` as the API, so restricting the daemon to a management
  address restricts both.

  `metrics_port` is a new key in `default_config.yaml`, defaulted so that a
  configuration file written for an older bmcd still parses. A request to
  `/metrics` on `:443` now answers 404.

### Removed

- **The metrics token, entirely.** `GET /api/bmc/metrics-token`,
  `POST /api/bmc/metrics-token/rotate`, the `metrics_token` operation, the
  bearer check on `/metrics`, and `/mnt/overlay/metrics-token`. Removed rather
  than left dormant: an endpoint that still exists is an endpoint someone will
  use.

- **The config export's `secrets` tier.** The metrics token was the only thing
  in it, so `secrets`, `contains_secrets` and the `secrets=1` parameter all
  described a credential that no longer exists. An empty `secrets=1` would be
  a control that lies.

  `format_version` is unchanged at 1 on purpose: an export written by an older
  board still imports, because serde ignores the `secrets` and
  `contains_secrets` it carries. A test asserts that. The token inside it is
  dropped, which is the right fate for a credential nothing takes.

### Side effect worth recording

The promotion gate no longer depends on the `/api/bmc` loopback bypass. It
used to reach through it to mint itself a token; it now makes one plain
request to 9110. The on-board `tpi` is the only remaining user of the bypass.

## [2.26.0] — 2026-09-09

### Added

- **`bmcd --openapi` prints the API document and exits** (towards
  step 4). It needs neither a config file nor a board, which is the point:
  the docs site has to render this spec, and until now the only place it
  existed was a running BMC. That is a chicken-and-egg problem for anybody
  deciding whether to install a release.

- **The release publishes `openapi.json`**, emitted by the binary that
  implements it and checksummed beside the source tarball. Emitted rather than
  committed, so it cannot describe a version that is not the one being
  released.

  The step refuses a document with fewer than twenty paths or five schemas. A
  generator that quietly fails produces a valid-looking file, and a
  valid-looking file is what would get published. Checked both ways before
  shipping: the real run reports `28 paths, 24 schemas` and exits 0; a stubbed
  empty document exits 1 saying so.

## [2.25.0] — 2026-09-09

### Added

- **The published schemas are now checked against what the daemon actually
  sends** (step 3). A schema is derived from a type and a response is
  serialised from the same type, so the two agree only as far as `schemars`
  and `serde` agree — and they part company over exactly the attributes this
  daemon uses: `skip_serializing_if`, `rename_all`, and serde `default`s.
  Where they part, the document describes a shape the board never sends, which
  is what `tpi`'s three dead formatters were made of.

  Six tests build what a board would send and hold it against what the
  document promises. Proven by making the two disagree on purpose: adding
  `#[schemars(rename_all = "PascalCase")]` beside `PortKind`'s
  `#[serde(rename_all = "lowercase")]` fails both switch-port tests, naming the
  schema. Removing it returns 13 passed.

  The cases chosen are the ones with something to get wrong: a board with no
  promotion log, where `promotion_history` is omitted entirely rather than sent
  as null; the same board mid-update with every field present; a switch port
  whose `kind` is a renamed enum; a port the driver never probed, with every
  optional absent at once; and a fan both held and governed.

  `jsonschema` is a **dev-dependency**, so none of this reaches the board.

### Fixed

- Nothing was wrong: `schemars` handles `skip_serializing_if` and
  `rename_all` correctly today. These tests record that and stop it drifting,
  which is a different and smaller claim than fixing something.

## [2.24.0] — 2026-09-09

### Added

- **The OpenAPI document now describes what seven operations answer with**
  (step 2). `/thermal`, `/health`, `/cooling`, `/network`,
  `/firmware/slots`, `/firmware/sources` and `/firmware/check` carry real
  response schemas instead of `{}`.

  The schemas are **derived from the very types the handlers serialise**, not
  written out beside them. The failure this exists to stop is a client written
  against a shape the daemon has never sent — `tpi` shipped three such
  formatters, and nobody noticed because a fourth bug stopped any of them
  running. A hand-written schema is that same failure with an extra step
  between it and the reader.

- **The operations that describe nothing are listed, not merely absent.**
  Eleven handlers assemble their answer with `json!` from several sources and
  have no single type to derive from. They are named in `UNTYPED`, their `200`
  says so in words, and a test requires every read operation to be either
  described or on that list. Proven by removing `/hostname` from it: the test
  fails naming exactly that path.

  Two more tests hold the rest together: nothing may be both described and
  declared undescribed, and every `$ref` in the document must resolve to a
  component that exists. A dangling `$ref` renders as an empty box in every
  viewer and generates a client that will not compile.

### Changed

- `schemars` is a new dependency, and it costs **186 KB** of release binary,
  measured rather than assumed: 12,747,768 bytes before, 12,938,240 after.
  About half a percent of the rootfs, against a CI gate at ninety.

  A first measurement said it was free, which was wrong: with nothing calling
  the derived impls the linker had stripped them all. The number above is from
  a build where the document actually references them.

## [2.23.0] — 2026-09-09

### Added

- **One audit line per mutating API call**. Until now a `power off`
  from the web interface, from `tpi` on the board and from a token over the
  network all looked the same in the log, because none of them was recorded
  with an identity. Each now writes a line on an `audit` target naming the
  action, the node, the caller, their address and the outcome.

  Written around the dispatcher rather than in each handler, for the same
  reason the dispatcher exists: there is one table of operations and two
  spellings of it, so an endpoint added later cannot quietly miss the line.
  Reads are not logged — they are most of the traffic and none of the risk.

- **The loopback bypass is named in that line.** `/api/bmc` skips
  authentication entirely for requests from the board itself; the line for one
  says `loopback (unauthenticated)` rather than folding it in with a real
  credential. It is the entry somebody reading an audit trail would most want
  to be able to find, and it is the fault this fork already documents.

- **Audit lines go to the system log as well as the rotating file.** Both
  `/tmp` and `/var/log` are tmpfs on this board, so a line that reaches only
  the file is gone at the next boot — which is exactly the event one would be
  trying to account for. They are sent to `/dev/log` as `authpriv.info`; a
  board with no syslogd keeps the file copy and says so once on startup.

  Verified against the board's own BusyBox syslogd, which renders the datagram
  as `Sep  9 14:57:06 my-board authpriv.info bmcd[4242]: …`.

### Changed

- **A bearer token now remembers who it was issued to.** The token store held
  only a last-access time, so a request authenticated by a token could not
  name its user — every audit line for every logged-in operator would have
  read the same. A unit test requires the username to come back from
  authorisation rather than merely `Ok`.

## [2.22.0] — 2026-09-09

### Fixed

- **A flash now targets the module that was asked for**. On a v2.5
  board all four modules sit behind one GL850 hub, so every module in maskrom
  enumerates at once — and `find_first` returned whichever answered first,
  ignoring the requested node. Its comment still said "only one node can be
  visible at any given time", which was true of v2.4's single mux. The result
  was a flash of node 2 that wrote node 1 and reported success, or
  "Several supported devices found" on a routine two-module bench.

  A device is now accepted only on the hub port that node is wired to. A
  device on any other port is refused, naming both: *"node 3 requested on
  1-1.3; found Rockusb on 1-1.1 instead"*. The whole failure mode was a
  success message, so the replacement had to be an error that says what it
  found.

  The same rule applies to the mass-storage side: `get_device_path` used to
  demand exactly one Rockchip block device on the entire board and give up
  otherwise. It now filters by port, so two modules in maskrom stop being an
  ambiguity to report and become two ports to tell apart.

- **The node-to-port mapping is read from the device tree, not assumed.** The
  v2.5 DTS declares `hub@1` with `node1@1` through `node4@4`, and the kernel
  publishes all of it under `/proc/device-tree`. Node N is port N on this
  board; hard-coding that would have been correct and would still have been a
  guess, and a wrong guess here writes the wrong module — which is the harm
  being fixed. A unit test builds a tree wired in the opposite order and
  requires the opposite answer.

  A board that describes no such hub — v2.4, one node visible at a time —
  yields no topology, and the first-match behaviour is kept unchanged. The
  device tree is therefore also the board-revision test, which is better than
  a revision string because it is the fact the kernel itself is acting on.

## [2.21.0] — 2026-09-09

### Added

- **A fan can now be held at a step**. `opt=set&type=cooling` takes a
  new optional `mode`: `manual` pauses the zone's governor and then writes the
  step, `auto` hands the fan back. Omitted, the request means exactly what it
  always did — write the step and leave the governor running — so a client
  written before this keeps its behaviour.

  Until now `set_cooling_speed` wrote `cur_state` into a zone whose policy is
  `step_wise`, and the governor returned the fan to the trip the board was
  above within a poll. The write succeeded and the setting did not survive,
  which is the defect behind the fan slider that springs back.

  The governor is paused *before* the step is written. A `step_wise` poll is
  short enough to land between two writes done the other way round, which
  would leave the governor off on a step nobody asked for. If the step then
  fails to write, the governor is handed back rather than left paused.

- **`type=cooling` reports `zone` and `overridden`**, so a client can tell
  whether a step it writes will hold instead of leaving a person to watch a
  slider and guess. `zone` is read from the zone's own `cdevN` symlinks rather
  than assumed: the kernel records the binding on the zone's side only, and
  `thermal_zone0` driving `cooling_device0` is true of this board, not of the
  interface.

- **`bmcd_cooling_overridden`**, 1 while a fan is held. A hold that outlives
  the person who set it is the failure mode worth alerting on.

### Changed

- **A held fan is taken back above the zone's hottest `active` trip**, checked
  every 15 seconds. This board declares no `critical` trip — the hottest thing
  in its device tree is `hot` at 95 °C, which notifies and does not act — so
  nothing else would intervene if a fan were left on a low step while the board
  climbed. Somebody who paused the governor and walked away is not expressing a
  preference about 80 °C.

  The ceiling is the zone's own trip rather than a constant, for the same
  reason the rest of the daemon reads its trips instead of carrying a table.

- **Every paused governor is resumed at startup.** A hold lives in the kernel,
  not in this process, so one left behind by a daemon that died is still in
  force with nothing tracking it.

- **A hold is deliberately not persisted**, which is the one way it differs
  from a plain speed. A persisted speed is replayed into a board whose governor
  overrules it immediately, so the worst it can do is be briefly wrong. A
  persisted hold would come back after a reboot with nothing regulating the fan
  and nobody present who remembers asking for it.

## [2.20.0] — 2026-09-09

### Added

- **`bmcd_process_threads`**. The companion to
  `bmcd_process_resident_bytes`, and the number that says *which kind* of
  growth is happening: a heap leak grows the resident set with the thread count
  flat, while a leaked task or an unreaped blocking thread grows both, because
  every thread carries a stack.

  Added because the 2026-09-09 outage could not be attributed. The board's
  memory series was queried afterwards and settles one thing: available memory
  fell about 0.95 MB a minute from 01:15 and **recovered at each daemon
  restart** (+3.4 MB, then +10.7 MB), so the memory was held by this process
  and freed when it exited. What it does not settle is whether that was the
  heap or threads. This metric answers that at a glance next time.

  Read from `/proc/self/status`, not by counting `/proc/self/task`, which would
  be a directory read per scrape on a 116 MB board.

### Changed

- **The hardware-less build starts**. `run_event_listener` opens
  `/dev/input/event0`, which exists only on the board, and returned an error
  `main` propagated -- so `--features stubbed`, the build whose entire purpose
  is running without a board, could not start on one. It now warns and carries
  on under that feature only. The default build, which is what the firmware
  compiles, still treats a missing input device as fatal.

  This does not make the daemon properly hardware-less. `/sys/class/thermal`
  is not stubbed at all: on a workstation it enumerates the host's cooling
  devices and reports them as the board's.


### Added

- **CI compiles for the board**. 2.15.0 multiplied two `statvfs`
  counts, which are `u64` on x86-64 and `u32` on this board's 32-bit ARM. Every
  CI job was green and the Buildroot cross-compile failed two hours later,
  because that build was the only thing in the estate that compiled this daemon
  for the target.

  A new `cross` job runs `cargo check` against
  `armv7-unknown-linux-gnueabihf` with an armhf sysroot, in about twenty
  seconds. Verified by reintroducing the 2.15.0 expression on a scratch tree:
  clippy stays green while the new job fails with `expected u32, found u64` at
  the comparison. That asymmetry is the whole point.

  The board is actually built **soft-float** (`BR2_ARM_EABI=y`), so its triple
  is `armv7-unknown-linux-gnueabi` -- Debian's `armel`, which Ubuntu does not
  carry. The hard-float target stands in for it, and the job asserts what makes
  that safe: rustc's cfg for the two differs in `target_abi` and nothing else,
  so type layout and integer widths are identical. The assertion fails if they
  ever diverge further.


## [2.19.1] — 2026-09-09

### Fixed

- **Two strings had source indentation in the middle of a sentence.** A literal
  wrapped across source lines and joined by rustfmt keeps the leading spaces of
  the continuation. Nothing complains: it compiles, it renders, and the
  exposition stays valid Prometheus.

  One was the `# HELP` text of `bmcd_firmware_promotion_total`, which is
  published to every scraper and shown in dashboard tooltips. The other was the
  error shown when parking an image with no SD card mounted.

- **A test that covered nothing.** The guard written for the above passed with
  the defect still present: both metric fixtures leave `promotion_history` at
  `None`, so neither renders the family the test was written for. It now fills
  the optional fields, and asserts the family is in the output before checking
  it -- so the test cannot go quiet again.

## [2.19.0] — 2026-09-09

### Added

- **A rollback can be named**. The interface said *"Rollback: version
  not readable"* — honest, because that volume is never mounted, and useless to
  somebody deciding whether to press Reboot.

  Only the stager ever knows: by the time the gate runs it is the *new* image
  reading `/etc/os-release`. So both stagers now write `REPLACES=` into the
  staged note, `S99postupdate` copies it to `/mnt/overlay/rollback-version` at
  the instant it promotes, and `firmware_slots` reports it as the rollback
  slot's version.

  A board with no such file still renders "not readable". The version is
  reported when it was recorded and never guessed — the same rule the rest of
  this endpoint follows.

## [2.18.0] — 2026-09-09

The board wedged at 02:11 UTC after losing roughly a megabyte a minute under
continuous polling. Its kernel still answered ICMP; nothing
listened. The four compute modules were untouched. Recovering it needs a
person at the rack, and the metrics could only show the *board's* memory
falling — not what was consuming it. These three changes are so the next
occurrence is diagnosable, and so one of the plausible causes cannot happen.

### Added

- **`bmcd_process_resident_bytes`**, this daemon's own resident set from
  `/proc/self/statm`. Board memory says the board is being consumed; only this
  says by whom. Its absence is why the diagnosis above had to be argued from
  timing rather than read off a graph.

### Fixed

- **The catalogue's `refreshing` flag can no longer stick.** It was cleared by
  a statement after `fan_out().await`, so a panic anywhere in the fan-out left
  it set for ever — and the interface polls every two seconds for as long as
  it is set. One browser tab left open then becomes a permanent 2-second poll
  of a board with 116 MB of RAM. It is cleared by a drop guard now, which runs
  on a panic as well as on success.

### Changed

- `FRESH_AFTER_ERROR` carries the arithmetic that makes it consequential: one
  configured source publishes no checksums and therefore errors routinely, so
  this two-minute value is the interval that actually governs, and each expiry
  spawns a shell and a `curl` per source.

## [2.17.0] — 2026-09-09

### Added

- **`bmcd_firmware_promotion_total{result}`**, counted from the
  gate's own log. Its history lived only in `/mnt/overlay/postupdate.log`, so
  "nineteen consecutive clean promotions" was a number counted by hand and
  written on a website, where it went stale.

  It had also gone *wrong*: the board's own log says **fifteen boots ran the
  gate and one was refused** — fourteen promotions, not nineteen. The
  hand-counted figure had drifted, which is the entire argument for the
  metric. The site's number will link to a query instead of a claim.

  `promoted` is derived as attempts minus rollbacks, because the gate has no
  single line meaning *kept*: it can finish through the metrics check, by
  skipping that check on a board with no `curl`, or by promoting anyway when
  there is no volume to fall back to. Deriving covers all three. The one
  inaccuracy is a board cut off mid-gate, whose unfinished attempt counts as
  promoted — said plainly in the metric's help text rather than hidden.
- `firmware_slots` carries `promotion_history`, so the same counts are
  available without a scrape credential.

## [2.16.0] — 2026-09-09

### Added

- **One path per operation** (step 1). `GET /api/bmc/thermal`,
  `POST /api/bmc/hostname`, and thirty-three more, each reaching **the same
  arm of the same dispatcher** as its `?opt=&type=` form — there is no second
  implementation to drift. The legacy form stays exactly as it is; it is what
  upstream's `tpi`, this fork's `tpi`, the web interface and a decade of
  scripts speak.

  What differs, and only on the new paths: a success answers with the bare
  result rather than `{"response":[{"result":…}]}`; a refusal answers with
  `application/problem+json` (RFC 9457) carrying the same message the legacy
  form puts in `result`; mutations are `POST` and take parameters as a form or
  a JSON body as well as in the query string, with the query string winning on
  a clash. `POST /firmware/sources` and `POST /config` accept the document
  itself as the JSON body — the shape a person would write — rather than only
  the escaped-string-in-a-parameter shape the legacy form needs.

- **`GET /api/bmc/openapi.json`**, OpenAPI 3.1, built from the same table that
  registers the routes, so an operation cannot be documented without existing
  or exist without being documented. This release describes every operation's
  path, method, summary, the parameters that are known, and the error shape.
  **Response bodies are still `{}`**: typing them from the serde types the
  handlers return is the next step, and an untyped-but-honest response is
  better than a typed one guessed from memory — the day before this was
  written, a client shipped three formatters against shapes this daemon has
  never sent.

### Changed

- `api_entry`'s dispatch is a function of its own, with two callers.

## [2.15.1] — 2026-09-09

### Fixed

- **Park mode did not compile for the board.** `statvfs`'s block counts are
  `u64` on x86-64 and **`u32` on this board's 32-bit ARM**, so
  `blocks_available() * fragment_size()` built on a workstation and failed to
  cross-compile — and would have overflowed at 4 GB if it had. Cast to `u64`
  before multiplying, which is what `select_staging_dir` two hundred lines
  below already does.

  Caught by the firmware build, not by `just check`. That is the point worth
  recording: **a green workstation check is not evidence the daemon builds for
  the board.** Nothing in this repository's CI cross-compiles; the firmware
  build is the only thing that does, and it is two hours long.

  The widening is a small generic rather than a cast at the call site, because
  neither `as u64` nor `u64::from` works on both: both are required for the
  target and both trip clippy on the host, where the types already match. A
  generic conversion is correct on both platforms and carries the reason with
  it, which a lint suppression would not.

## [2.15.0] — 2026-09-09

### Added

- **`type=thermal` reports each zone's trip points**. The governor is
  `step_wise`, so the fan's step is a *consequence* of which trips the board
  has crossed — and "the fan is on step 4" with no reason attached is the
  question this fork was asked to investigate. Measured on the board:
  `fan_min` 20 °C, `fan_low` 45 °C, `fan_mid` 60 °C, `fan_high` 70 °C, all
  `active`, plus `hot` at 95 °C; the board reads 50.6 °C, which is above
  `fan_low`, which is step 4. Nothing mysterious, and now nothing hidden.

  Read from sysfs rather than written into a client, for the same reason the
  cooling levels are: it is a fact about *this* board. The trip type is passed
  through as the kernel spells it rather than mapped, so a client that meets an
  unfamiliar one shows it instead of swallowing it.

## [2.14.0] — 2026-09-09

### Added

- **Config export and import**. `opt=get&type=config` returns
  everything a person has configured as one JSON document — hostname, time
  servers, firmware sources, node names — and `opt=set&type=config` applies
  one. Board B is a named milestone, and the first thing anyone will want is
  "make it like board A"; today that is five settings re-entered by hand plus a
  metrics token re-pasted into a scrape config.

  **An allow-list, never "everything on the overlay."** The overlay also
  carries `htoprc` and a zero-byte `crond.reboot`, residue of tools that were
  removed, and a wholesale copy would clone that junk to a board that never had
  them.

  **The token is what makes an export sensitive.** `secrets=1` includes the
  metrics token; without it the key is absent from the document entirely rather
  than present and empty. `contains_secrets` is on the document's face, because
  the difference decides how the file has to be handled and nobody will
  remember which request produced it. A token being imported is validated as
  hexadecimal — it is written into a `KEY=VALUE` file and used as a Basic-auth
  password, so a newline or a colon in it would forge a field or split a
  credential.

  **Import is deliberately not transactional.** A hostname and a set of
  firmware sources cannot be rolled back together, and reporting a partial
  apply as a failure would leave an operator unsure which half took. Every
  field reports its own outcome as applied, skipped or failed.

  **`power_on_time` is never imported.** It is when *this* board last powered a
  node on; carried to another board it would report an uptime that never
  happened.

  The network configuration is not included and will not be: it is per-board by
  definition and already has its own reset path.
- `metrics_token::peek()` reads the stored token without minting one. A backup
  must record what a board has, not create a credential as a side effect of
  being backed up — which `ensure()` would have done.

## [2.13.0] — 2026-09-09

### Added

- **The time sources are a setting**. `opt=get&type=ntp` returns the
  configured servers, whether the running image can accept any, and the clock's
  state; `opt=set&type=ntp&servers=a,b` replaces them and reloads chrony live.

  The image ships `pool pool.ntp.org iburst`, so a board synchronises straight
  to the public pool with no way to change that short of an SSH session. The
  RTC covers boot, so this is not about correctness at power-on: it is about
  the one time somebody is standing at the board — a WAN outage — when chrony
  loses its only source and the clock quietly stops being disciplined.

  Written as a chrony `sourcedir` file rather than by rewriting
  `/etc/chrony.conf`: that config is in the read-only image, and
  `chronyc reload sources` picks up the change without restarting chronyd or
  losing the discipline it has built up. The first server is written with
  chrony's `prefer`, and only the first — chrony treats several preferred
  sources as equals, which is not what an ordered list means.

  Server names are validated against an allow-list before they are written,
  and that is not politeness: the lines are `server <value> iburst` in another
  daemon's config file, so a value carrying a newline would append directives
  of its own. `configurable` reports false on an image whose `chrony.conf`
  predates the `sourcedir` line, because a setting that is saved and silently
  never read is worse than one that is absent.

- **The hostname is a control**. `opt=get&type=hostname` returns the
  live name and the one that takes effect at the next boot — they differ when
  someone has run `hostname` by hand — and `opt=set&type=hostname&name=…`
  changes both and restarts `mdnsd` so the board stops advertising the name it
  no longer has.

  Validated as a single DNS label: letters, digits and hyphens, at most 63,
  no leading or trailing hyphen, and **no dots**. The file format would accept
  a qualified name and `mdnsd` would then advertise `a.b.local`, which is not
  what anyone meant.

  Renaming changes the `instance` label on every metrics series, so a
  Prometheus history does not follow it. That is a decision, not a side
  effect, and it belongs to whoever presses the button — the interface says so
  before it happens.

## [2.12.0] — 2026-09-09

### Added

- **Park an uploaded image instead of installing it**.
  `opt=set&type=firmware&park=1` writes the image to `/mnt/sdcard/firmware/`
  and stops: nothing is staged, nothing is armed, and the catalogue's `local`
  source lists it on the next read like any other candidate.

  Until now an upload was never a thing you *had*, only a thing that
  *happened* — `os_update` stages into a scratch directory, runs `osupdate` on
  it at once, and deletes the directory. That made the browser's upload
  control a second way to install, bypassing the catalogue, so an operator
  could upload one image and install another with the interface never showing
  which.

  Three refusals, each for a measured reason. The card must be mounted:
  `/mnt/sdcard` is an empty directory when no card is in the slot, and writing
  there fills the root filesystem instead. It must have room. And the write
  goes to a `.partial` file that is renamed only once it is complete and
  synced, because a truncated image in the directory the catalogue reads would
  be offered for install.

  Parking does **not** make the already-staged refusal, and that is
  deliberate: nothing is being armed, so a board with an image already staged
  can still be given another to choose from later.

## [2.11.0] — 2026-09-09

### Fixed

- **The catalogue no longer blocks the page, or every other request with it**.
  Measured on the board first, because the
  ticket held a hypothesis and not a diagnosis:

  | request | before |
  |---|---|
  | `firmware_available&refresh=1`, four sources | **15.9 s** |
  | the same, asking for one source | **15.7 s** |
  | cached | 0.18 s |

  Three faults, compounding. The fan-out ran the sources through a single
  `spawn_blocking` and a `.map()`, so it cost their **sum** rather than the
  slowest. The cache mutex was **held for the whole of it**, so a "check now"
  froze every other reader too — including a page that wanted nothing but the
  cached list, which is why the freeze looked like it happened on open. And
  asking for one source refreshed all four, because the refresh was never per
  source at all.

  Now: one `spawn_blocking` per source through a `JoinSet`, answers reordered
  to the configured order; the lock taken only to store the result; and a
  caller gets the cached catalogue at once with `refreshing` set while the
  refresh runs behind it. `refresh=1` starts that refresh instead of waiting
  for the entry to age out, and returns immediately.

### Added

- `Catalog.refreshing` and `Catalog.age_seconds`, so a page can draw a spinner
  on its own control and say how old the list is without parsing a timestamp
  and trusting two clocks. `refreshing` is omitted when false, so a settled
  catalogue serialises exactly as before.
- The catalogue is primed at start-up. Otherwise the first caller after a boot
  pays for the fan-out, and that is the person watching a board come back from
  a firmware update.
- A refresh already in flight is joined, not duplicated: four sources would
  otherwise become twelve requests against a GitHub quota of sixty an hour.

## [2.10.1] — 2026-09-09

### Fixed

- **A parked image is ordered against what is running**. A local
  candidate was reported with an `unknown` relation whatever its name, so a
  `v2.8.1-rc1` on the SD card while the board ran v2.8.0 showed as `?`, sorted
  under "older or unrelated", and `tpi firmware check` never mentioned it.
  Found while flashing the gate test image.

  The old comment argued that a file on a card carries no promise that its name
  reflects its contents. True — and that is what the `trust` column says, which
  already reads `unverified` for every local file. Declining to order as well
  told the user the same thing twice and hid a real upgrade. Version-shaped
  names are now ordered; anything else still declines.
- Local candidates are listed newest first by that same ordering. A lexical
  sort put `v2.9.0` above `v2.10.0` in a list whose own `relation` fields said
  the opposite.
- `prerelease` is set from the tag rather than hard-coded to `false`, so a
  candidate can be labelled as one.

### Added

- `app::version`, an ordering for release tags, with the two rules this fork
  has already got wrong somewhere: numbers compare as numbers (`2.10.0` is
  after `2.9.0`, which a text compare reverses), and a prerelease comes before
  its own release (`v2.8.1-rc1` is after `v2.8.0` and before `v2.8.1`).
  Anything not version-shaped compares to nothing at all, because a build
  stamped `VERSION=local` once sorted first and made every release on the list
  look like an upgrade.

## [2.10.0] — 2026-09-08

### Changed

- Rust 1.98.1 across the workspace, dependencies refreshed, and 23 clippy lints
  fixed rather than suppressed. `NodeType`, `DummyValidator` and
  `FalseValidator` deleted as unused; an `unreachable!()` in `utils` replaced by
  `as_chunks::<2>()`, which makes the case impossible instead of asserting it.

## [2.9.0] — 2026-09-08

### Changed

- Firmware sources point at `excavador-turing/BMC-Firmware`. A board that still
  holds a retired location is migrated on load and the result persisted, so the
  move needs no action on the board.

## [2.8.0] — 2026-09-08

### Added

- Firmware sources are configurable and catalogued: GitHub releases, an HTTP
  directory, or the SD card, each candidate reported with how it compares to
  the running version and how much is known about its integrity.
- `firmware_install`, so a chosen version can be staged.

## [2.7.0] — 2026-09-07

### Added

- `/metrics` authenticates with its own token rather than the root password, so
  a scrape credential cannot touch `/api/bmc`.
- The daemon reports whether a newer firmware release exists.

### Changed

- Every switch metric series carries `kind`, not only the ones that are present.

## [2.5.0] — 2026-09-07

### Added

- `firmware_info` reports *which* image is staged, not merely that one is.
- The kernel release is reported on the About page.
- A release is published when a version tag is pushed.

## [2.4.0] — 2026-09-06

### Added

- A Prometheus scrape endpoint, behind authentication.
- The SoC temperature and the cooling state, the fan's real duty from the
  device tree, the running firmware slot and what a rollback lands on, and the
  condition of the BMC itself.
- A browser can authenticate the serial websocket.

### Fixed

- `/info` is no longer served unauthenticated over plain HTTP.
- A ban answers with 429 and a `Retry-After` rather than "wrong password".
- Only `http/1.1` is offered over ALPN, so h2 framing is unreachable.

[Unreleased]: https://github.com/excavador-turing/bmcd/compare/v2.19.0...hive
[2.19.0]: https://github.com/excavador-turing/bmcd/releases/tag/v2.19.0
[2.18.0]: https://github.com/excavador-turing/bmcd/releases/tag/v2.18.0
[2.17.0]: https://github.com/excavador-turing/bmcd/releases/tag/v2.17.0
[2.16.0]: https://github.com/excavador-turing/bmcd/releases/tag/v2.16.0
[2.15.1]: https://github.com/excavador-turing/bmcd/releases/tag/v2.15.1
[2.15.0]: https://github.com/excavador-turing/bmcd/releases/tag/v2.15.0
[2.14.0]: https://github.com/excavador-turing/bmcd/releases/tag/v2.14.0
[2.13.0]: https://github.com/excavador-turing/bmcd/releases/tag/v2.13.0
[2.12.0]: https://github.com/excavador-turing/bmcd/releases/tag/v2.12.0
[2.11.0]: https://github.com/excavador-turing/bmcd/releases/tag/v2.11.0
[2.10.1]: https://github.com/excavador-turing/bmcd/releases/tag/v2.10.1
[2.10.0]: https://github.com/excavador-turing/bmcd/releases/tag/v2.10.0
[2.9.0]: https://github.com/excavador-turing/bmcd/releases/tag/v2.9.0
[2.8.0]: https://github.com/excavador-turing/bmcd/releases/tag/v2.8.0
[2.7.0]: https://github.com/excavador-turing/bmcd/releases/tag/v2.7.0
[2.5.0]: https://github.com/excavador-turing/bmcd/releases/tag/v2.5.0
[2.4.0]: https://github.com/excavador-turing/bmcd/releases/tag/v2.4.0
