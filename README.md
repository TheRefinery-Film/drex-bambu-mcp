# Drex Bambu MCP

Ask a local MCP client how a print is going or request a fresh view of the build plate. This independent, read-only project was tested with one Bambu Lab H2D on macOS. Version 0.1.0 is an experimental release.

| Tool | Result |
| --- | --- |
| `h2d_status` | JSON with available progress, layers, temperatures, remaining minutes, job name and errors from LAN MQTT |
| `h2d_camera` | One JPEG from the H.264 chamber camera over RTSPS |

Both tools take no arguments. The server uses standard input and output. It has no listening web port and cannot submit, stop or modify a print. The watch command runs separately in a terminal.

## Quick start on macOS

Use Python 3.12 or newer and Bambu Studio installed in Applications. The server reads the printer CA certificate supplied with Studio. Studio can be closed. No Python packages are required. Camera snapshots require FFmpeg on PATH or at the Apple Silicon Homebrew location. If you use Homebrew, run `brew install ffmpeg` for snapshots.

1. Extract the ZIP and open Terminal in the directory containing server.py. Keep the Mac and printer on the same local subnet.
2. Find the printer's IPv4 address, serial and LAN access code on the printer. For camera access, enable **LAN Only Liveview**. Our H2D worked with **LAN Only Mode** off. Leave Developer Mode unchanged.
3. Run the commands below. Accept the default certificate path if Studio is in Applications. Enter the access code only at the hidden prompt or leave it blank and supply DREX_ACCESS_CODE through your client's environment.

```sh
python3 --version
python3 -I server.py setup
python3 -I server.py status
python3 -I server.py camera preview.jpg
python3 -I server.py config
```

The final command prints a configuration fragment using absolute paths. Merge its drex-bambu entry into your local stdio MCP client's mcpServers object. Preserve existing entries. Restart the client and ask it to call h2d_status. Clients that accept only remote HTTP servers cannot launch this program directly. Moving the folder requires regenerating the fragment.

## Privacy and configuration

Setup creates ~/.config/drex-bambu/printer.json with owner-only permissions. A code entered during setup is stored there as **plain text**. The environment variable takes precedence. Setup refuses to overwrite an existing file. To use another printer, set DREX_CONFIG to a new absolute file path before setup and config. Use distinct entry names for separate server processes.

Share the release ZIP only. Keep configuration, camera images and logs private. The MCP client receives tool results, including any print names and images, and may send them to its provider. Allow access only to clients you trust. Treat job names as untrusted text. Do not expose the printer ports to the internet.

The server validates the certificate chain against the selected CA file and checks the certificate common name against the configured printer serial instead of using a DNS hostname. Strict X.509 profile checking is disabled for compatibility with the printer chain. Never substitute an untrusted certificate file.

## Monitoring and testing

```sh
python3 -I server.py watch
python3 -m unittest -v
```

Watch prints a JSON line roughly every 90 seconds. It exits at a terminal or idle state, on connection failure or on Ctrl-C. It does not store images or schedule background jobs. To log locally, redirect output to a private file outside the project directory.

Tests use simulated inputs and require no printer. A separate live check on an H2D verified the stdio handshake, both tools, JPEG decoding and rejection of a mismatched serial. Other printers, operating systems and firmware versions are unverified.

## Troubleshooting

- **No telemetry**. Check the IP, serial, code and direct LAN route. The server listens for up to ten seconds for reports on TCP 8883. Some reports omit individual fields.
- **No snapshot**. Verify LAN Only Liveview, TCP 322 connectivity, H.264 and FFmpeg. Choose a new output filename each time. The CLI never overwrites an image.
- **PermissionError**. Check the configuration path and run `chmod 600 ~/.config/drex-bambu/printer.json` for the default configuration.
- **Certificate error**. Verify the printer identity, system time and Studio certificate path. Keep verification enabled.
- **Client timeout**. Allow at least 30 seconds for a camera request. Check the CLI first.

MIT licensed. This project is independent of Bambu Lab. It contains no vendor certificates or firmware.
