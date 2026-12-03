# Initial XOR seeds

The bundled 3.4 protocol profile provides initial seeds for CN, Asia, America, Europe and TW/HK/MO. The decoder tries the configured seeds against the login handshake and uses the match to identify the region. Each login then has a separate session key.

## Read or refresh seeds

```console
zzz-disc-archiver seed
zzz-disc-archiver seed --online --game-dir "path/to/ZenlessZoneZero Game"
```

The first command reads the bundled profile and works offline. The second reads the installed PC client's `ZenlessZoneZero_Data/resources.assets` and queries its official dispatch service over HTTPS. Omit `--game-dir` to check common Windows install locations. If both clients are installed, give the path of the one you want to query.

A CN client queries the mainland dispatch service. An international client queries its regional list and derives the available seeds for Asia, America, Europe and TW/HK/MO. The regional lookups can succeed independently. The command reports any unavailable regions and leaves the bundled profile as installed. The Bilibili channel has no validation.

## How the lookup works

1. The embedded client configuration provides the build channel and the matching `DispatchVersion`, `DispatchSeed` and `Token` values.
2. The official dispatch endpoint lists the region gateways. The gateway request uses the installed build's parameters. Requests and redirects stay on HTTPS subdomains of `juequling.com` or `zenlesszonezero.com`. The requests carry client build parameters and use no player account credentials.
3. The tool decodes the gateway response with the bundled client protocol key, then derives a 64-bit initial XOR seed from the resulting Ec2b configuration. Query parameters, gateway responses and Ec2b blobs stay out of the command output.
4. The decoder uses that initial seed to read the handshake and identify the region. The login handshake provides the inputs for deriving the session key used to read inventory messages.

After a game update, query with the updated client if a seed has changed. A seed obtained online does not update command IDs or protobuf definitions. The decoder still needs a protocol profile for that game version.

The international discovery and Ec2b flow follow [AleXu224/zzz_packet_capture](https://github.com/AleXu224/zzz_packet_capture/blob/f86c1876ae03b2ffe6ccd4b043a944d11c8dfb8d/src/dispatch/dispatch.hpp). The implementation is in [dispatch.py](../src/zzz_disc_archiver/dispatch.py).
