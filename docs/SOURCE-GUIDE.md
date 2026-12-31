# Library source and replacement guide

Applies to the Linux x86_64 application of SFTP Access Manager 0.2.0rc12 with Python 3.12. Obtain the source companion and notices companion from the same release as the application, at no additional charge. Verify the publisher signature and the companion digests and then use sha256sum -c SHA256SUMS in each extracted directory. Do not mix the companion files into the managed application's inventory.

## Source locations

- python/psycopg-3.3.10.tar.gz is the Python source distribution. python/psycopg-binary-3.3.10.tar.gz is the complete upstream project tag, including psycopg_c, the extension inputs, tools/ci/copy_to_binary.py and the wheel workflows. The binary package index itself provides wheels only.
- Follow .github/workflows/packages-bin.yml and build-and-cache-libpq.yml from that tag for the x86_64 manylinux2014 build. The checked driver used libpq 18.7 and OpenSSL 3.5.10. tools/ci/build_libpq.sh includes the upstream patch setting the default GSS encryption mode to disabled, the library configuration and the Kerberos and LDAP build steps. tools/ci/strip_wheel.sh and the wheel repair step explain the relocated libraries. Preserve the patch when reproducing the upstream behavior. The application project made no edits to the shipped upstream wheels.
- native/ contains source for PostgreSQL, OpenSSL, Kerberos and OpenLDAP and the original source RPMs for keyutils, Cyrus SASL and e2fsprogs. Use the source RPMs' spec files, patches and corresponding development dependencies. The library used from e2fsprogs is lib/et. The other error library comes from Kerberos.
- For libxcrypt use the supplied 4.5.2 release and build/install-libxcrypt.sh with build/build_utils.sh in the manylinux2014 x86_64 build environment. The pinned image digest is sha256:c163a278006f45883c117b4166b93cdc7b574b62e58292ed9e52879579841d77. Use LIBXCRYPT_VERSION 4.5.2, LIBXCRYPT_HASH 71513a31c01a428bccd5367a32fd95f115d6dac50fb5b60c779d5c7942aec071 and the upstream release downloads directory. The script adjusts the symbol map and builds the compatibility ABI. Run the recipe only in a disposable build image. It changes that image's system libraries.
- Additional Python extension sources and build/cargo.json document the associated Rust package versions, hashes and upstream source locations. They are supplemental references for permissively licensed dependencies. The archive is not a full offline development environment.

For the libxcrypt build, use the image's build settings for the x86_64 manylinux2014 policy. The upstream script uses the build utilities next to it, the image compiler environment and its cross-compiler entry point. The source URL is https://github.com/besser82/libxcrypt/releases/download/v4.5.2/libxcrypt-4.5.2.tar.xz. The preset variable LIBXCRYPT_DOWNLOAD_URL is the part ending in /download. To use the local source, supply a local mirror with the same version directory and filename. The upstream script builds the compatibility library with the obsolete glibc ABI enabled. Wheel repair then gives the library a hash-qualified name.

## Use a modified library

Use a separate directory and an ordinary account. Copy the application wheel and dependency wheels to a local wheel directory and create a Python 3.12 virtual environment. Install the original wheel set there with pip using --no-index and --find-links. Verify the untouched reference before substituting a library.

For a modified Python implementation, unpack the Python source, make the desired changes and build a wheel using its pyproject.toml backend. Install that wheel in the copy with pip --force-reinstall --no-deps. For a modified binary extension, build from the full driver tag with the workflows above, install the resulting compatible psycopg-binary wheel in the copy and select PSYCOPG_IMPL=binary. A modified native dependency can be built from its source before the wheel repair step. Rebuild and repair the wheel with the substituted library so the loader uses the matching shared object names. Keep the driver's Python and extension versions compatible.

To use the Python implementation with a locally maintained libpq, install a compatible public libpq.so.5 on the test system and select PSYCOPG_IMPL=python in the test process. Original application metadata requests the binary extra. Keep the original metadata for an unmodified reference installation. An alternative deployment without that extra needs its own packaging and tests.

Check the selected implementation and linked client version in the test environment.

```sh
python -c 'from psycopg import pq; print(pq.__impl__, pq.version())'
```

Test against a disposable database using full certificate verification. Check both matching and mismatched server identities, SCRAM authentication, migrations and rollback before using a replacement. Project signatures attest only to the original files. Keep modified copies separate from a managed site and follow the applicable license terms when redistributing changes.
