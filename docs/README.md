# SFTP Access Manager

**Operator guide · Edition 7 · Application 0.2.0rc11 · Candidate for supervised evaluation**

Manage SFTP accounts, folder permissions and personal SSH keys on a dedicated Linux host. The database records desired access. Workers apply approved changes and the scheduler compares them with the host. A submitted request alone does not establish that access has changed.

| Task | Guide |
| --- | --- |
| Understand identity, access decisions and enforcement | [Architecture](architecture.md) |
| Prepare a host, verify the release and enable enforcement | [Installation](installation.md) |
| Admit a site, grant access and respond to a finding | [Operations](operations.md) |
| Preserve withdrawals and prevent reuse of retired keys | [Recovery](recovery.md) |
| Decide whether this pilot fits your environment | [Supported scope and limits](limitations.md) |
| Find included projects and their licenses | [OSS acknowledgements](oss-acknowledgements.md) |
| Locate library sources and replace a dependency | [Library source guide](SOURCE-GUIDE.md) |

Use a single supervised Rocky Linux 9.9 x86_64 host on one controlled network. Keep the independent administrative console available. Start with disposable accounts and no customer data. Authorize operational use separately for each site.

Check the application version and digest against the owner's release record. Verify the guide edition separately before using privileged instructions. A rehearsal signature does not establish publisher approval.

Copyright 2026 Teemu Suuronen. The original guide is licensed under the [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0). The guide archive includes LICENSE and NOTICE.
