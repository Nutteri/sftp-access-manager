import { useCanManage } from "../../components/Navigation";
import { Fingerprint } from "../../components/Fingerprint";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactElement } from "react";
import { Link, useParams } from "react-router-dom";

import {
  getUser,
  listInboundAuthorizedKeys,
  updateInboundAuthorizedKeyStatus
} from "../../api/operations";
import type { InboundAuthorizedKey } from "../../api/types";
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
  const { apiClient } = usePrincipal();
  const queryClient = useQueryClient();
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
      description="The assigned end user enrolls keys in the portal."
      actions={
        <div className="page-actions">
          <Link className="secondary-button" to={`/users/${userId}`}>
            Back to user
          </Link>
        </div>
      }
    >
      <UserDetailTabs userId={userId} />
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
                  {key.entitlement_id ? <span>Managed in the portal</span> : !manageKeys ? null : key.enabled ? (
                    <button className="danger-button compact" type="button" onClick={() => onToggle(key, false)}>
                      Disable
                    </button>
                  ) : null}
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

