# Verify 0.2.0rc11

The application, installer and guides have separate publisher signatures. The outer ZIPs group files for transport. Each signature covers the exact SHA256SUMS file inside its directory. The checksums cover the payloads. Treat any additional file as untrusted.

| Download | Directory | Namespace |
| --- | --- | --- |
| sftp-access-manager-0.2.0rc11-application.zip | application | sftp-manager-application-v1 |
| sftp-access-manager-0.2.0rc11-installer.zip | installer | sftp-manager-installer-v1 |
| sftp-access-manager-0.2.0rc11-guides.zip | guides | sftp-manager-guides-v1 |

## Establish trust

Confirm the publisher fingerprint through an independent trusted channel. The [public trust file](allowed_signers) uses the principal `release`. A copy from the download location alone cannot establish trust. The expected Ed25519 fingerprint is `SHA256:R5xSO/ymw5uyoQzNu7krAqzoJNl+D36IG508V24Btps`.

Run the following as an ordinary user in an empty private directory with the three ZIPs and your checked copy of allowed_signers. Compare the first command's output before proceeding.

```sh
awk '{print $3, $4}' allowed_signers | ssh-keygen -lf -
```

## Verify the signed contents

```bash
set -eu
for group in application installer guides
do
  python3 -m zipfile -e "sftp-access-manager-0.2.0rc11-$group.zip" .
  (
    cd "$group"
    ssh-keygen -Y verify -f ../allowed_signers -I release \
      -n "sftp-manager-$group-v1" -s SHA256SUMS.sig < SHA256SUMS
    sha256sum --strict -c SHA256SUMS
  )
done
```

Stop on any error. The [application](application/SHA256SUMS), [installer](installer/SHA256SUMS) and [guides](guides/SHA256SUMS) lists are mirrored here for inspection. For the dated record mentioned in application/VERIFY.md and the operator guide, use the [release notes](../RELEASE.md). No separate owner decision file or fourth signature is required.

Keep both companion ZIPs with the application. For the browser notice overlay follow application/VERIFY.md. Extract the verified installer archive into a protected location. Copy only application.tar.gz, SHA256SUMS and SHA256SUMS.sig from the **application** directory beside install.sh. The installer expects the independently checked trust file at /root/sftpm-allowed-signers, owned by root, mode 0600. Follow [installer instructions](../installer/INSTALL.md).
