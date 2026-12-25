# detections

Detection and hunting queries in KQL (Microsoft Sentinel, Defender for Endpoint) and SPL (Splunk), from my posts at [shenanigo.github.io](https://shenanigo.github.io/).

**Searchable overview with copy buttons: https://shenanigo.github.io/detections/**

**All queries are marked `untested`.** Test them against your own data before relying on them. Table, index and field names depend on your environment.

## Detections

Meant to become alerts after baselining.

<!-- detections -->
| Rule | ATT&CK | Query | Status |
| --- | --- | --- | --- |
| ClearFake C2 domains | T1071.001 | [KQL](detections/clearfake-c2.kql) · [SPL](detections/clearfake-c2.spl) | untested |
| Browser starts an interpreter with a download or obfuscation command | T1204.004, T1059.001 | [KQL](detections/clickfix-browser-interpreter.kql) · [SPL](detections/clickfix-browser-interpreter.spl) | untested |
| NemesIIS: IIS worker starts a shell or discovery tool (CVE-2026-142748) | T1190, T1059.001, T1059.003 | [KQL](detections/nemesiis-w3wp-child.kql) · [SPL](detections/nemesiis-w3wp-child.spl) | untested |
| NemesIIS: connections to reported worm and miner infrastructure | T1071.001 | [KQL](detections/nemesiis-worm-infrastructure.kql) · [SPL](detections/nemesiis-worm-infrastructure.spl) | untested |
<!-- /detections -->

## Hunting

Noisier queries that need a person to read the results.

<!-- hunting -->
| Rule | ATT&CK | Query | Status |
| --- | --- | --- | --- |
| Browser connects to BSC testnet RPC nodes (EtherHiding) | T1102 | [KQL](hunting/clearfake-bsc-testnet-rpc.kql) · [SPL](hunting/clearfake-bsc-testnet-rpc.spl) | untested |
| Rare destinations with only one or two URIs (first pass) | T1071.001 | [KQL](hunting/cobalt-strike-single-uri.kql) · [SPL](hunting/cobalt-strike-single-uri.spl) | untested |
| NemesIIS: VB compiler run followed by another child of the IIS worker | T1190 | [KQL](hunting/nemesiis-compile-then-child.kql) · [SPL](hunting/nemesiis-compile-then-child.spl) | untested |
| NemesIIS: request URIs with Unicode quotes or line separators | T1190 | [KQL](hunting/nemesiis-request-markers.kql) · [SPL](hunting/nemesiis-request-markers.spl) | untested |
| POST requests to the WordPress batch API (CVE-2026-63030) | T1190 | [KQL](hunting/wp2shell-batch-post.kql) · [SPL](hunting/wp2shell-batch-post.spl) | untested |
<!-- /hunting -->

## Adding a rule

One `.kql` and one `.spl` file with the same name. Start both with the header used in the existing files. A rule is `tested` once it has matched a simulated event.

On every push to `main`, a GitHub Action checks the rules, then rebuilds the overview page, the ATT&CK coverage view, the [Navigator layer](https://shenanigo.github.io/detections/navigator.json) and the tables above. A missing file or header, headers that differ between `.kql` and `.spl`, an unknown status or a duplicate title stop the build. A new ATT&CK technique needs one line in `TACTICS` in `build.mjs`. To preview locally, run `node build.mjs` and open `index.html`.

Only public sources and lab data belong here.

## License

[MIT](LICENSE). The single-URI technique is by [Mehmet Ergene](https://academy.bluraven.io/blog/detecting-cobalt-strike-https-beacons-with-simple-method).
