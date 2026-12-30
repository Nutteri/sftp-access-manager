# Third-party notices for SFTP Access Manager 0.2.0rc11

This project uses independent open-source components. Their authors retain their rights. The Apache license for the original application does not replace the terms below. The OSS acknowledgements in the notices archive list the component versions. The accompanying notices archive contains the license texts, copyright notices and disclaimers. The source archive contains library sources and build material. Keep both with the application distribution.

Verify the signed checksum list. Obtain rc11-notices.zip and rc11-sources.zip alongside the matching binary. Redistributors must preserve access to the matching library sources at no additional charge.

## Database client

This software uses Psycopg and Psycopg Binary 3.3.10, licensed under GNU LGPL version 3. The included keyutils library and libxcrypt are provided under GNU LGPL version 2.1, with later-version options as stated upstream. Retain the GNU license texts in the terms directory. Recipients may modify the libraries and reverse engineer the combined work to debug those modifications under the applicable terms. No project restriction limits those rights.

Use the accompanying source archive to inspect, rebuild or replace the libraries. The application loads the client through Python imports and shared libraries. Work on a copy under your control. See SOURCE-GUIDE.md for the source locations, upstream changes and replacement procedure. No publisher key or access to a production machine is required to exercise these rights.

The binary driver includes PostgreSQL client code, OpenSSL, Kerberos, two error-reporting libraries, OpenLDAP, Cyrus SASL, keyutils and libxcrypt. Preserve the individual licenses and notices, including the complete Kerberos NOTICE and OpenLDAP COPYRIGHT and LICENSE. The following acknowledgement is required by Cyrus SASL.

> This product includes software developed by Computing Services at Carnegie Mellon University (http://www.cmu.edu/computing/).

## Notice locations in the companion archive

| Directory or file | Material |
|---|---|
| python/ | Original wheel license files, author lists and additional notices for source fragments. Includes separate notices in Alembic, CFFI, Click, Mako and Uvicorn. |
| browser/ | React, React DOM, Scheduler, React Router, TanStack Query, Vite and the Rollup plugin attribution. |
| BROWSER-NOTICES.txt | Combined browser notices for local delivery alongside the management and portal interfaces. |
| native/ | Client libraries, cryptographic libraries, libffi and build-script terms. The two libcom_err implementations have separate origins. |
| rust/ | Upstream notice files collected from the extension build locks. Extra optional and target-specific entries are included conservatively. Their presence does not imply use on this platform. |
| terms/ | Shared license texts including GPL, LGPL, Apache and Unicode terms. |
| SHA256SUMS | Checksums of the files in the archive. Verify the archive itself against the release manifest first. |

Licenses permitting a choice of terms retain the choices stated upstream. Source files with separate terms keep their own notices. Third-party authors and maintainers do not endorse this distribution.
