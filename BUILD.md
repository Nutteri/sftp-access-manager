# Build and test from source

Use a disposable Linux workspace as an ordinary user. These commands exercise the source tree. Use the signed release kits for deployment.

## Backend

Use Python 3.12 with a fresh virtual environment. The two lock files pin runtime and tooling dependencies. The source package includes Apache license metadata added during release preparation. Locally built wheels can differ from the frozen binary.

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r deploy/runtime.lock -r deploy/tooling.lock
python -m pytest -q
python -m hatchling build -t wheel
```

## Browser interfaces

Use Node.js 24 and npm 11. Both interfaces are built from the same package.

```sh
cd frontend
npm ci --ignore-scripts
npm run test:run -- --maxWorkers=2
npm run build
```

The public tests cover application logic and simulated host behavior. They do not commission a host or replace supervised installation, security and recovery checks.
