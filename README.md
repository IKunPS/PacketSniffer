# PacketSniffer

A GUI packet viewer/editor for *corrupted*, adapted to work as a frontend for
[**ys4e/sniffer-tool**](https://github.com/ys4e/sniffer-tool).

![Screenshot](screenshot.png)

## Overview

This fork does **not** capture packets on its own. Instead, it connects to
[ys4e/sniffer-tool](https://github.com/ys4e/sniffer-tool) over a WebSocket and
renders the decoded packets it streams. `sniffer-tool` handles the heavy lifting
(pcap capture, KCP, crypto, protobuf decoding); this app provides the ImGui-based
viewer and filtering on top of that stream.

## Features
- Live packet view fed from `sniffer-tool` over WebSocket
- Auto-reconnect; optional application-level heartbeat for bidirectional servers
- Filtering
- Favorite packets
- Optionally save received packets to `packets.jsonl` for offline inspection

## Usage
1. Build and run [ys4e/sniffer-tool](https://github.com/ys4e/sniffer-tool) and
   make sure its WebSocket server is listening.
2. Launch `PacketSniffer`.
3. Open the **Options** menu and click **Connect WS**. By default it connects to
   `ws://localhost:8080`. The status indicator in the menu bar shows the
   connection state (Connecting / Connected / Reconnecting / Failed).

> The default WebSocket endpoint (`ws://localhost:8080`) must match the address
> exposed by your `sniffer-tool` instance.

Note: the file is **not** a single valid JSON document — each object block is
individually parseable. To load it programmatically, split on blank lines and
parse each block.

## How to build
Requirements:
- Visual Studio 2026 (MSVC v145 toolset)

## Credits
- [Akebi-Group/Akebi-PacketSniffer](https://github.com/Akebi-Group/Akebi-PacketSniffer) — original packet sniffer this is based on
- [ys4e/sniffer-tool](https://github.com/ys4e/sniffer-tool) — capture/decode backend this edition pairs with
