# Odall Verify

**Check the evidence behind Odall Private from your own machine.**

This command-line tool verifies an Intel TDX quote, identifies the keys it binds, and compares the measured workload with the releases in [policy.json](policy.json). It supports GLM 5.4 Abliterated. All decisions run locally. No Odall account, Odall API call or inference request is involved.

## First run

Use Node.js 24.22.1 or later on macOS or Linux. Start in the extracted source directory.

```sh
npm ci --ignore-scripts
npm test
node src/cli.mjs public
```

The tests use generated fixtures. Verification commands require internet access. The default check uses the supplier's published CPU quote. It independently checks the signing key and measured image digests. A PASS applies only to the scope printed at the end.

| Question | Command after `node src/cli.mjs` | Credentials |
| --- | --- | --- |
| Which software and signing key does the published CPU evidence identify? | `public` | None |
| How do the measured images compare to their source? | `public --source` | None |
| Does the current environment bind these encryption and signing keys to a fresh challenge? | `live --key-file PATH` | Supplier key |
| Does my saved receipt verify under the historical signing key? | `receipt receipt.json` | None |
| Does the signed request match a fingerprint I saved separately? | `receipt receipt.json --fingerprint-file fingerprint.txt` | None |

Append `--json` for one structured result. Exit code 0 means all checks requested for that mode passed. Exit code 1 means unverified, including network failures. Automation should check the exit code, `ok`, `mode`, and `sourceCompared`. For a request match, require `requestMatched` as well. Reject errors, timeouts and missing results.

## Check the software

```sh
node src/cli.mjs public --source
```

This optional check needs Git, Python 3, temporary storage and access to public container registries and GitHub. Downloads can reach several gigabytes. Use an isolated environment without unrelated secrets. The checker fetches exact commits into a temporary bare repository, reads image layers, and can run two checksum-pinned Python build patches on temporary copies. No image is started. Review [the implementation](src/source.mjs) before enabling this option.

For each measured image the checker examines the pinned base, layer history, configuration and application files against the specified Dockerfile, build arguments and source commit. The report distinguishes files compared byte-for-byte from entries explained by build or package rules. Unexpected changes fail verification. Base layers are trusted by digest. This is a source comparison, with no claim of a bit-for-bit reproducible build or review of all dependencies. The OS is checked by measurement only.

## Verify a live key

```sh
node src/cli.mjs live --key-file "$HOME/.config/odall/supplier.key"
```

Provide your own Trishool API key in a regular file readable only by you (mode 0600). Never use an Odall buyer key here. The tool sends the credential only to the fixed supplier attestation endpoint and refuses redirects. A live challenge may use supplier attestation quota. The CLI never submits a chat, prompt or payment.

Each run generates a random 32-byte nonce. It checks TDX evidence, recomputes the ACI binding of the complete workload keyset and nonce, checks expiry and key identifiers, and verifies fresh GPU evidence through NVIDIA NRAS. The protected PCIe path also compares device identities to the supplier's published inventory. The command prints the SHA-256 of the raw ML-KEM-768 public key. Supply an independently observed 64-character lowercase hex value with `--expect-key` to require equality.

If your client has an unexpired Odall Private session, save only the public fields `key`, `signers`, `digest` and `expires` to a local JSON file. Omit the ticket. Run the following before using the key.

```sh
node src/cli.mjs live --key-file "$HOME/.config/odall/supplier.key" --session session.json
```

A mismatch or expired session stops verification. Keys can rotate. A fresh challenge by itself cannot prove which key another application actually used, or whether a particular prompt was processed. This tool does not test decryption by sending a message.

## Check a past answer

```sh
node src/cli.mjs receipt receipt.json --fingerprint-file fingerprint.txt --json
```

Use the original signed v2 JSON receipt for one request. The optional fingerprint file holds the lowercase SHA-256 hex of the encrypted request blob that the client saved independently before dispatch. The verifier sends only the attestation ID to the supplier to retrieve the public record and evidence. Neither the receipt nor the fingerprint is uploaded. The supplier can observe that lookup and the caller's IP address.

The verifier recomputes the public report data using the supplier's challenge, signing key, model release ID and engine. It checks the Intel quote, signature, session, declared encryption scheme, model, weights and admission window. Admission and revocation timestamps come from the supplier. The historical CPU quote provides no fresh GPU challenge. A receipt with no separately supplied fingerprint cannot establish that it was your request.

## Review the policy

The first entry in [policy.json](policy.json) is the sole candidate accepted for current checks. Older entries are restricted to historical receipts, including an earlier signed model label for the same pinned model release. A new supplier release fails closed until the local policy is reviewed. A verifier policy update does not activate a release on Odall.

- [Hardware and key checks](src/verify.mjs) use [Phala ACI](https://github.com/Dstack-TEE/private-ai-gateway/tree/main/clients/verifier-ts) and [Trishool verification primitives](https://github.com/TrishoolAI/trishool-verify). The software compares quote measurements with local pins and verifies the measured KMS root. The public mode relies on the supplier for the choice and age of the published evidence.
- [Provenance](src/source.mjs) uses the [public serving repository](https://github.com/TrishoolAI/trishool-miner). Review the pinned commits, images, launch configuration, KMS root and OS measurements independently. A measurement alone says nothing about code quality.
- [Weights](src/weights.mjs) reconstructs the Merkle root from published file hashes. The tool does not download every weight shard or directly observe GPU memory. The live workload keyset binds the manifest identifier.
- External services include the [supplier catalog](https://api.trishool.ai/v1/public/attestations), Intel verification collateral via Phala PCCS, NVIDIA attestation services for live mode, and source registries for `--source`. The tool cannot establish operator retention practices, every historical action, or anonymity.

See [SECURITY.md](SECURITY.md) for reporting and [NOTICE](NOTICE) for upstream acknowledgements. Licensed under [Apache-2.0](LICENSE).
