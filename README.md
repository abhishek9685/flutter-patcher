# FlutterPatch - single-file Flutter TLS-unpinning patcher (non-root)

**One `.py` file, one command.** `flutter_patch.py` is fully self-contained: both
patchers and the permissive network security configs are embedded in it, so you
do not need to clone any external repository or install keystone. The only extra
Python package is `capstone`.

It pulls an installed app (base APK + all splits) from a non-rooted phone over
adb, disables Flutter's built-in TLS certificate verification, relaxes the app's
network security config, re-signs everything and reinstalls the result.

> For authorised security testing only. Use it on apps you own or have explicit
> permission to test.

## What it does

```
python flutter_patch.py com.example.app
```

1. `adb shell pm path com.example.app` -> pulls the base APK and every split to
   `out/<package>/original/`.
2. Every APK is rewritten:
   - `libflutter.so` (all ABIs found): BoringSSL's `ssl_verify_peer_cert` is
     located from the binary itself (BoringSSL error-string / `ERR_put_error`
     call-site fingerprinting + Capstone disassembly, same logic as
     `adityatelange/patch-libflutter-tls`) and overwritten with a stub that
     returns `ssl_verify_ok` (0). ARM/ARM64/x86/x86_64 stubs are encoded by
     hand.
   - the app's `networkSecurityConfig` XML (found by its
     `network-security-config` marker, binary AXML or plain text) is replaced
     with an embedded permissive config that trusts system + user CAs and allows
     cleartext.
   - stale v1 (JAR) signature files are removed.
3. `zipalign -P 16 4` (16 KB page alignment for uncompressed `.so` files), then
   `apksigner sign` with a local key, then `apksigner verify` + `zipalign -c`.
4. Uninstalls the original app (its data is wiped) and runs
   `adb install-multiple` with all patched APKs.

Patched APKs end up in `out/<app>/patched/`.

## Requirements

- Python 3.9+ and [Capstone](https://www.capstone-engine.org/):
  `python -m pip install -r requirements.txt` (or `python -m pip install capstone`)
- Android SDK **build-tools** (`zipalign`, `apksigner`, `aapt2`) and
  **platform-tools** (`adb`). Found automatically in `ANDROID_HOME`,
  `%LOCALAPPDATA%\Android\Sdk`, `~/Android/Sdk`, or on `PATH`; otherwise pass
  `--sdk` / `--build-tools` / `--adb`.
- A JDK: `java` on `PATH`, and `keytool` in `JAVA_HOME` or next to `java`.
- Phone with USB debugging enabled, connected by USB and unlocked.

## Usage

```powershell
# installed app: pull -> patch -> sign -> reinstall (one command)
python flutter_patch.py com.example.app

# several devices connected
python flutter_patch.py -s <adb-serial> com.example.app

# local APK: build the patched APK only (out/<name>/patched/)
python flutter_patch.py C:\downloads\app.apk

# local APK and install it (uninstalls the old app first)
python flutter_patch.py C:\downloads\app.apk --install

# folder of split APKs, or .apks / .xapk / .apkm archive
python flutter_patch.py C:\downloads\splits\
python flutter_patch.py C:\downloads\app.xapk --install
```

On Windows the `flutter-patch.cmd` wrapper does the same thing:
`.\flutter-patch.cmd com.example.app`.

| Option | Meaning |
| --- | --- |
| `-s, --serial ID` | adb device serial (needed when more than one device is attached) |
| `--install` | local input: also uninstall the original and install the patched APKs |
| `--no-install` | package input: build the APKs only, do not touch the device |
| `--no-uninstall` | do not uninstall the original before installing (only if it is already removed) |
| `--no-flutter` | skip the `libflutter.so` patch |
| `--no-netsec` | skip the network security config patch |
| `--xml-path res/xml/foo.xml` | explicit network security config entry, if auto-detection is ambiguous or finds nothing |
| `--out DIR` | output folder (default: `out/` next to the script) |
| `--sdk DIR`, `--build-tools DIR`, `--adb PATH` | override tool locations |
| `--keep-work` | keep temporary working files |
| `-v, --verbose` | verbose `libflutter.so` analysis |

## Signing the patched APK (required)

Android will **not** install a modified APK unless it is signed again - any edit
to the APK invalidates its original signature. `flutter_patch.py` signs the
patched APK automatically (`zipalign` -> `apksigner sign` -> `apksigner verify`)
with a local key stored in `.keys/flutterpatch.keystore`.

If you need to sign a patched APK on your phone (for example after manual
edits, or without the Android SDK), you can use
[APK Explorer & Editor (AEE)](https://github.com/apk-editor/APK-Explorer-Editor) -
it can sign APKs on-device with a test key or your own key. Since the signing
key differs from the original app's, uninstall the original app first before
installing the signed APK (uninstalling wipes the app's data).

## After patching: getting the traffic to your proxy

- Flutter's `dart:io` networking normally **ignores the Android Wi-Fi proxy**.
  To intercept, route the device traffic through a **VPN-based** capture/MITM
  tool (for example HTTP Toolkit's Android app, Reqable, or PCAPdroid's
  SSL-decryption mode), or redirect the phone's traffic at the network level.
- Install your proxy's CA certificate as a **user** certificate on the phone when
  the capture tool asks. The `libflutter.so` patch makes Flutter's own BoringSSL
  accept the proxy certificate; the network security config patch lets the app's
  Java/native stack trust the user CA.
- Some apps reject (or detect) a per-network Wi-Fi proxy. If the app fails to
  connect when the proxy is set in Wi-Fi settings, try the **global** setting
  instead (use your computer's LAN IP from a physical phone; `127.0.0.1` only
  applies on an emulator):
  `adb shell settings put global http_proxy http://<proxy-ip>:<port>`
  (clear it afterwards with `adb shell settings put global http_proxy :0`).
- Works best for Flutter apps that use the default `dart:io` HTTP stack.

## Limitations (important)

- **This is still per-app.** A truly universal, install-once, non-root APK is
  not possible on stock Android: the sandbox forbids one app from patching
  another app's process, and Flutter's TLS code lives in each app's own
  `libflutter.so`. Rooted devices can use an LSPosed/Zygisk module such as
  SSLUnpinner, FlutterTap or ssl-kill-switch-lsposed instead.
- **Reinstalling wipes the original app's data** (different signing key).
- **Signature checks break.** Apps that depend on Play Integrity / SafetyNet,
  Firebase / Google Sign-In, or their own signature check may refuse to run.
- If auto-detection finds no network security config, the app's Java/native
  stack will not trust user CAs (Flutter's own stack is still patched). Pass
  `--xml-path` only if you know the entry exists; apps without a
  `networkSecurityConfig` are not modified for this.
- Split APKs are all re-signed with the same key and must be installed together -
  the tool does that for you.
- Preinstalled / system apps cannot be uninstalled without root.
- The tool does not add proxy redirection or inject a Frida gadget; it only does
  the two patches above, plus signing/installing.

## Files

- `flutter_patch.py` - the whole tool: Flutter/TLS patch, network security
  config patch (configs embedded as base64), tool discovery, signing, adb
  push/install. Nothing else is needed at runtime except `capstone` and the
  Android SDK/JDK tools.
- `flutter-patch.cmd` - Windows wrapper.
- `requirements.txt` - the single Python dependency (`capstone`).
- `.keys/flutterpatch.keystore` - local signing key, generated once on first
  run.

## Attribution

The Flutter TLS patch logic is adapted from
<https://github.com/adityatelange/patch-libflutter-tls> (MIT, (c) 2026 Aditya
Telange; itself based on NVISOsecurity/disable-flutter-tls-verification),
inlined into `flutter_patch.py`; upstream docs mention keystone-engine for ARM
stubs, which this file no longer needs.

## Tested on

- `LocalSend 1.19.1` x86_64 APK: full package-mode run against an Android 17
  (API 37) x86_64 emulator - pulled `base.apk`, patched `libflutter.so` (1/1,
  `ssl_verify_peer_cert` entry replaced with `xor eax,eax; ret` + NOPs),
  re-signed, uninstalled the original and installed the patched APK. The app
  launched, `MainActivity` stayed in the foreground, and Flutter logged its
  normal startup with no crash.
- `LocalSend 1.19.1` arm64 APK: `ssl_verify_peer_cert` located with a strong
  match (all three BoringSSL reason codes), entry replaced with
  `mov w0, #0; ret` + NOPs, APK re-signed and verified.
- Synthetic APKs with restrictive plain-text and binary-AXML network security
  configs: the entry was replaced with the embedded permissive config, and the
  results passed `zipalign -c -P 16 4` and `apksigner verify`.

