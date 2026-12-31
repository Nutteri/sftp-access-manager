# OSS acknowledgements

[Operator guide](README.md) · SFTP Access Manager 0.2.0rc12

SFTP Access Manager relies on the work of open-source maintainers and contributors. We thank the communities behind the projects listed below.

This index groups the software included in the application and its browser interface by license. Version numbers refer to the distributed packages. Each component retains its own terms. The index supplements the original copyright notices, licenses and source materials required for redistribution.

Obtain the third-party notices and library source companions with the application. This index alone is insufficient for redistribution.

## Apache License 2.0 (Apache-2.0)

[License text](https://www.apache.org/licenses/LICENSE-2.0)

- [bcrypt 5.1.0](https://pypi.org/project/bcrypt/5.1.0/)
- [OpenTelemetry API 1.46.2](https://pypi.org/project/opentelemetry-api/1.46.2/)
- [OpenSSL](https://openssl-library.org/source/license/) — TLS and cryptography support in the database driver and cryptography package.

## Apache License 2.0 or BSD 3-Clause License

- [cryptography 51.0.1](https://pypi.org/project/cryptography/51.0.1/) — the project offers a choice of [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) or [BSD-3-Clause](https://spdx.org/licenses/BSD-3-Clause.html). The wheel includes both texts.

## BSD 3-Clause License (BSD-3-Clause)

[License text](https://spdx.org/licenses/BSD-3-Clause.html)

- [Click 8.5.1](https://pypi.org/project/click/8.5.1/)
- [idna 3.22](https://pypi.org/project/idna/3.22/)
- [MarkupSafe 3.0.4](https://pypi.org/project/MarkupSafe/3.0.4/)
- [pycparser 3.12](https://pypi.org/project/pycparser/3.12/)
- [python-dotenv 1.2.4](https://pypi.org/project/python-dotenv/1.2.4/)
- [Starlette 1.11.2](https://pypi.org/project/starlette/1.11.2/)
- [Uvicorn 0.58.0](https://pypi.org/project/uvicorn/0.58.0/) — includes a separate notice for Django-derived type definitions.

## MIT License (MIT)

[License text](https://spdx.org/licenses/MIT.html)

### Application services

- [Alembic 1.20.1](https://pypi.org/project/alembic/1.20.1/)
- [annotated-doc 0.0.7](https://pypi.org/project/annotated-doc/0.0.7/)
- [annotated-types 0.8.0](https://pypi.org/project/annotated-types/0.8.0/)
- [AnyIO 4.16.0](https://pypi.org/project/anyio/4.16.0/)
- [FastAPI 0.168.3](https://pypi.org/project/fastapi/0.168.3/)
- [h11 0.16.0](https://pypi.org/project/h11/0.16.0/)
- [Mako 1.4.3](https://pypi.org/project/Mako/1.4.3/)
- [Pydantic 2.14.4](https://pypi.org/project/pydantic/2.14.4/)
- [pydantic-core 2.50.5](https://pypi.org/project/pydantic-core/2.50.5/)
- [pydantic-settings 2.16.4](https://pypi.org/project/pydantic-settings/2.16.4/)
- [SQLAlchemy 2.1.10](https://pypi.org/project/SQLAlchemy/2.1.10/)
- [typing-inspection 0.4.5](https://pypi.org/project/typing-inspection/0.4.5/)
- CFFI also includes an MIT-licensed source fragment credited to Rose Davidson.
- [libffi 3.4.6](https://github.com/libffi/libffi/tree/v3.4.6) supplies native calling support to CFFI.

### Browser interface

- [React 19.2.7](https://www.npmjs.com/package/react/v/19.2.7)
- [React DOM 19.2.7](https://www.npmjs.com/package/react-dom/v/19.2.7)
- [Scheduler 0.27.0](https://www.npmjs.com/package/scheduler/v/0.27.0)
- [React Router 7.18.8](https://www.npmjs.com/package/react-router/v/7.18.8)
- [TanStack Query Core 5.101.0](https://www.npmjs.com/package/@tanstack/query-core/v/5.101.0)
- [TanStack React Query 5.101.0](https://www.npmjs.com/package/@tanstack/react-query/v/5.101.0)
- [Vite 6.4.6](https://www.npmjs.com/package/vite/v/6.4.6) — module loading helpers.
- [Rollup CommonJS plugin](https://www.npmjs.com/package/@rollup/plugin-commonjs) — generated interoperability helper supplied through Vite.

## MIT No Attribution (MIT-0)

- [CFFI 2.1.1](https://pypi.org/project/cffi/2.1.1/) — [MIT-0](https://spdx.org/licenses/MIT-0.html), with the file-specific exception listed above.

## Python Software Foundation License and related terms

- [typing-extensions 4.16.0](https://pypi.org/project/typing-extensions/4.16.0/) — [PSF-2.0](https://spdx.org/licenses/PSF-2.0.html). The distribution includes the complete upstream license file.
- Click includes code derived from the Python option parser. Mako includes an adaptation of Armin Ronacher’s abstract syntax tree utilities. These files retain additional notices.

## GNU Lesser General Public License version 3 (LGPL-3.0-only)

[LGPL version 3](https://spdx.org/licenses/LGPL-3.0-only.html) · [GPL version 3](https://spdx.org/licenses/GPL-3.0-only.html)

- [Psycopg 3.3.10](https://pypi.org/project/psycopg/3.3.10/)
- [Psycopg Binary 3.3.10](https://pypi.org/project/psycopg-binary/3.3.10/)

These libraries provide the PostgreSQL client interface. Their licenses preserve recipients’ rights to modify the libraries and debug those modifications.

## Additional database client libraries

The binary driver includes libraries with independent terms. Version attribution uses the driver's build recipe and distribution package comparisons.

- [PostgreSQL client library 18.7 (libpq)](https://www.postgresql.org/about/licence/)
- [Kerberos 1.22.2, GSSAPI and supporting libraries](https://web.mit.edu/kerberos/) including libcom_err, plus a separate libcom_err from e2fsprogs 1.42.9.
- [OpenLDAP 2.6.16 client and encoding libraries](https://www.openldap.org/software/release/license.html)
- [Cyrus SASL 2.1.26](https://www.cyrusimap.org/sasl/)
- [Keyutils 1.5.8](https://www.kernel.org/pub/linux/utils/kernel/keyutils/) and [libxcrypt 4.5.2](https://github.com/besser82/libxcrypt/releases/tag/v4.5.2) under [LGPL 2.1](https://spdx.org/licenses/LGPL-2.1-only.html) with the alternatives and file-specific terms stated upstream.

The [Cyrus SASL acknowledgement](https://raw.githubusercontent.com/cyrusimap/cyrus-sasl/master/COPYING) applies to the SASL component.

> This product includes software developed by Computing Services at Carnegie Mellon University (http://www.cmu.edu/computing/).

## Native components in Python extensions

The following Rust library versions were identified from build paths in the bcrypt, cryptography and pydantic-core extensions. These entries credit the projects visible in those binaries. The list may omit components whose build paths were removed. Where several licenses are offered, the original project terms govern the choice.

- **Apache-2.0 OR MIT** — [indexmap 2.14.0](https://crates.io/crates/indexmap/2.14.0), [uuid 1.23.4](https://crates.io/crates/uuid/1.23.4).
- **Apache-2.0** — [openssl 0.10.82](https://crates.io/crates/openssl/0.10.82).
- **BSD-3-Clause** — [asn1 0.25.1](https://crates.io/crates/asn1/0.25.1).
- **MIT OR Apache-2.0** — [ahash 0.8.12](https://crates.io/crates/ahash/0.8.12), [base64 0.23.1](https://crates.io/crates/base64/0.23.1), [bcrypt-pbkdf 0.11.0](https://crates.io/crates/bcrypt-pbkdf/0.11.0), [blowfish 0.10.0](https://crates.io/crates/blowfish/0.10.0), [getrandom 0.3.3](https://crates.io/crates/getrandom/0.3.3), [hashbrown 0.17.1](https://crates.io/crates/hashbrown/0.17.1), [hex 0.4.3](https://crates.io/crates/hex/0.4.3), [idna 1.1.0](https://crates.io/crates/idna/1.1.0), [itoa 1.0.19](https://crates.io/crates/itoa/1.0.19), [num-bigint 0.4.6](https://crates.io/crates/num-bigint/0.4.6), [num-integer 0.1.46](https://crates.io/crates/num-integer/0.1.46), [once_cell 1.21.3](https://crates.io/crates/once_cell/1.21.3), [once_cell 1.21.4](https://crates.io/crates/once_cell/1.21.4), [pbkdf2 0.13.0](https://crates.io/crates/pbkdf2/0.13.0), [percent-encoding 2.3.2](https://crates.io/crates/percent-encoding/2.3.2), [pyo3 0.30.1](https://crates.io/crates/pyo3/0.30.1), [pyo3-ffi 0.30.1](https://crates.io/crates/pyo3-ffi/0.30.1), [regex 1.13.1](https://crates.io/crates/regex/1.13.1), [regex-automata 0.4.18](https://crates.io/crates/regex-automata/0.4.18), [regex-syntax 0.8.11](https://crates.io/crates/regex-syntax/0.8.11), [serde_json 1.0.151](https://crates.io/crates/serde_json/1.0.151), [sha2 0.11.0](https://crates.io/crates/sha2/0.11.0), [smallvec 1.16.2](https://crates.io/crates/smallvec/1.16.2), [url 2.5.8](https://crates.io/crates/url/2.5.8).
- **MIT** — [bcrypt 0.19.3](https://crates.io/crates/bcrypt/0.19.3), [jiter 0.19.0](https://crates.io/crates/jiter/0.19.0), [lru 0.18.5](https://crates.io/crates/lru/0.18.5), [openssl-sys 0.9.118](https://crates.io/crates/openssl-sys/0.9.118), [pem 4.0.0](https://crates.io/crates/pem/4.0.0), [speedate 0.18.0](https://crates.io/crates/speedate/0.18.0).
- **MIT/Apache-2.0** — [lexical-parse-float 1.0.6](https://crates.io/crates/lexical-parse-float/1.0.6).
- **Unicode-3.0** — [icu_normalizer 1.5.0](https://crates.io/crates/icu_normalizer/1.5.0).
- **Unlicense OR MIT** — [aho-corasick 1.1.3](https://crates.io/crates/aho-corasick/1.1.3), [memchr 2.7.4](https://crates.io/crates/memchr/2.7.4).

The [Unicode License](https://www.unicode.org/license.txt) covers the identified ICU normalization component. The Rust idna and bcrypt libraries are distinct from the Python packages with similar names.

## Platform software

The installer obtains platform packages through the host’s configured repositories. Rocky Linux, Python, OpenSSH, PostgreSQL server, nginx, systemd and SELinux are installed or supplied by the operating system. This list distinguishes the host environment from the libraries bundled inside the application archive.
