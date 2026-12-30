import { useCanManage } from "../../components/Navigation";
import { Fingerprint } from "../../components/Fingerprint";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactElement } from "react";
import { Link, useParams } from "react-router-dom";

import {
  createInboundAuthorizedKey,
  getUser,
  listInboundAuthorizedKeys,
  updateInboundAuthorizedKeyStatus
} from "../../api/operations";
import type { InboundAuthorizedKey, InboundAuthorizedKeyCreate } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import {
  DesiredStatePageFrame,
  EmptyBlock,
  ErrorBlock,
  InlineMutationError,
  KeyStatusBadge,
  LoadingBlock,
  UserDetailTabs,
  keyLabel,
  timestampDisplay
} from "./DesiredStateShared";
import { desiredStateQueryKeys } from "./queryKeys";

export function InboundKeysPage(): ReactElement {
  const { userId = "" } = useParams();
  const canAdd=useCanManage("keys");
  const { apiClient } = usePrincipal();
  const queryClient = useQueryClient();
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [selectedKey, setSelectedKey] = useState<InboundAuthorizedKey | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const userQuery = useQuery({
    queryKey: desiredStateQueryKeys.user(userId),
    queryFn: () => getUser(apiClient, userId),
    enabled: userId.length > 0,
    retry: false
  });
  const keysQuery = useQuery({
    queryKey: desiredStateQueryKeys.inboundKeys(userId),
    queryFn: () => listInboundAuthorizedKeys(apiClient, userId),
    enabled: userId.length > 0,
    retry: false
  });
  const createMutation = useMutation({
    mutationFn: (payload: InboundAuthorizedKeyCreate) => createInboundAuthorizedKey(apiClient, userId, payload),
    onSuccess: async (key) => {
      setSuccessMessage(`Created ${keyLabel(key)}.`);
      setShowCreateForm(false);
      setSelectedKey(key);
      await queryClient.invalidateQueries({ queryKey: desiredStateQueryKeys.inboundKeys(userId) });
    }
  });
  const statusMutation = useMutation({
    mutationFn: ({ keyId, enabled }: { keyId: string; enabled: boolean }) =>
      updateInboundAuthorizedKeyStatus(apiClient, userId, keyId, { enabled }),
    onSuccess: async (key) => {
      setSuccessMessage(`${key.enabled ? "Enabled" : "Disabled"} ${keyLabel(key)}.`);
      setSelectedKey(key);
      await queryClient.invalidateQueries({ queryKey: desiredStateQueryKeys.inboundKeys(userId) });
    }
  });

  const keys = keysQuery.data ?? [];

  return (
    <DesiredStatePageFrame
      title={`${userQuery.data?.username ?? "User"} SSH Keys`}
      description="Manage authorized public keys. The UI does not edit authorized_keys files."
      actions={
        <div className="page-actions">
          <Link className="secondary-button" to={`/users/${userId}`}>
            Back to user
          </Link>
          {canAdd && <button className="primary-button" type="button" onClick={() => setShowCreateForm(true)}>
            Create inbound key
          </button>}
        </div>
      }
    >
      <UserDetailTabs userId={userId} />
      {showCreateForm ? (
        <InboundKeyForm
          onCancel={() => setShowCreateForm(false)}
          onSubmit={(payload) => createMutation.mutateAsync(payload)}
          error={createMutation.error}
        />
      ) : null}
      {successMessage !== null ? <p className="success-message">{successMessage}</p> : null}
      {userQuery.error !== null ? <ErrorBlock title="User unavailable" error={userQuery.error} /> : null}
      {keysQuery.isLoading ? <LoadingBlock label="Loading inbound keys..." /> : null}
      {keysQuery.error !== null ? <ErrorBlock title="Inbound keys unavailable" error={keysQuery.error} /> : null}
      {keysQuery.data !== undefined && keys.length === 0 ? (
        <EmptyBlock title="No inbound keys" detail="No authorized public keys was returned for this user." />
      ) : null}
      {keys.length > 0 ? (
        <InboundKeysTable
          keys={keys}
          selectedKeyId={selectedKey?.id ?? null}
          onSelect={setSelectedKey}
          onToggle={(key, enabled) => {
            const action = enabled ? "enable" : "disable";
            if (window.confirm(`Confirm ${action} for ${keyLabel(key)}?`)) {
              statusMutation.mutate({ keyId: key.id, enabled });
            }
          }}
        />
      ) : null}
      <InlineMutationError error={statusMutation.error} />
      {selectedKey !== null ? <InboundKeyDetail keyMetadata={selectedKey} /> : null}
    </DesiredStatePageFrame>
  );
}

function InboundKeyForm({
  onSubmit,
  onCancel,
  error
}: {
  onSubmit: (payload: InboundAuthorizedKeyCreate) => Promise<InboundAuthorizedKey>;
  onCancel: () => void;
  error: Error | null;
}): ReactElement {
  const [label, setLabel] = useState("");
  const [fingerprint, setFingerprint] = useState("");
  const [publicKey, setPublicKey] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [clientError, setClientError] = useState<string | null>(null);

  async function submit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (publicKey.trim().length === 0) {
      setClientError("Public key is required.");
      return;
    }
    setClientError(null);
    await onSubmit({
      label: label.length > 0 ? label : null,
      fingerprint,
      public_key: publicKey,
      enabled
    }).catch(() => undefined);
  }

  return (
    <form className="form-panel" aria-label="Create inbound authorized key" onSubmit={(event) => void submit(event)}>
      <div className="form-grid">
        <label>
          <span>Label</span>
          <input value={label} onChange={(event) => setLabel(event.target.value)} />
        </label>
        <label>
          <span>Fingerprint</span>
          <input value={fingerprint} onChange={(event) => setFingerprint(event.target.value)} />
        </label>
        <label>
          <span>Public key</span>
          <textarea value={publicKey} onChange={(event) => setPublicKey(event.target.value)} />
        </label>
        <label className="checkbox-field">
          <input type="checkbox" checked={enabled} onChange={(event) => setEnabled(event.target.checked)} />
          <span>Enabled</span>
        </label>
      </div>
      {clientError !== null ? (
        <p className="inline-error" role="alert">
          {clientError}
        </p>
      ) : null}
      <InlineMutationError error={error} />
      <div className="form-actions">
        <button className="primary-button" type="submit">
          Create inbound key
        </button>
        <button className="secondary-button" type="button" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

function InboundKeysTable({
  keys,
  selectedKeyId,
  onSelect,
  onToggle
}: {
  keys: InboundAuthorizedKey[];
  selectedKeyId: string | null;
  onSelect: (key: InboundAuthorizedKey) => void;
  onToggle: (key: InboundAuthorizedKey, enabled: boolean) => void;
}): ReactElement {
  const manageKeys=useCanManage("keys");
  return (
    <div className="table-wrap">
      <table className="data-table">
        <thead>
          <tr>
            <th>Label</th>
            <th>Fingerprint</th>
            <th>Status</th>
            <th>Created</th>
            <th>Last updated</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          {keys.map((key) => (
            <tr key={key.id}>
              <td>{keyLabel(key)}</td>
              <td><Fingerprint value={key.fingerprint}/></td>
              <td>
                <KeyStatusBadge enabled={key.enabled} />
              </td>
              <td>{timestampDisplay(key.created_at)}</td>
              <td>{timestampDisplay(key.updated_at)}</td>
              <td>
                <div className="action-row">
                  <button className="secondary-button compact" type="button" onClick={() => onSelect(key)}>
                    {selectedKeyId === key.id ? "Viewing" : "View"}
                  </button>
                  {key.entitlement_id ? <span>Managed through human access</span> : !manageKeys ? null : key.enabled ? (
                    <button className="danger-button compact" type="button" onClick={() => onToggle(key, false)}>
                      Disable
                    </button>
                  ) : (
                    <button className="primary-button compact" type="button" onClick={() => onToggle(key, true)}>
                      Enable
                    </button>
                  )}
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function InboundKeyDetail({ keyMetadata }: { keyMetadata: InboundAuthorizedKey }): ReactElement {
  return (
    <article className="placeholder-card detail-card" aria-label="Inbound key detail">
      <div className="card-title-row">
        <div>
          <h3>{keyLabel(keyMetadata)}</h3>
          <p className="muted">{keyMetadata.id}</p>
        </div>
        <KeyStatusBadge enabled={keyMetadata.enabled} />
      </div>
      <dl className="detail-grid">
        <div>
          <dt>Fingerprint</dt>
          <dd><Fingerprint value={keyMetadata.fingerprint}/></dd>
        </div>
        <div>
          <dt>Created</dt>
          <dd>{timestampDisplay(keyMetadata.created_at)}</dd>
        </div>
        <div>
          <dt>Last updated</dt>
          <dd>{timestampDisplay(keyMetadata.updated_at)}</dd>
        </div>
      </dl>
      <div>
        <strong>Public key</strong>
        <pre className="key-material">{keyMetadata.public_key}</pre>
      </div>
    </article>
  );
}

