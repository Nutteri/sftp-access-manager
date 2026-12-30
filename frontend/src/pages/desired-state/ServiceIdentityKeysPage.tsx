import { useCanManage } from "../../components/Navigation";
import { Fingerprint } from "../../components/Fingerprint";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactElement } from "react";
import { Link, useParams } from "react-router-dom";

import {
  getUser,
  listServiceAccountIdentityKeys,
  updateServiceAccountIdentityKeyStatus
} from "../../api/operations";
import type { ServiceAccountIdentityKey } from "../../api/types";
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

export function ServiceIdentityKeysPage(): ReactElement {
  const { userId = "" } = useParams();
  const { apiClient } = usePrincipal();
  const queryClient = useQueryClient();
  const [selectedKey, setSelectedKey] = useState<ServiceAccountIdentityKey | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const userQuery = useQuery({
    queryKey: desiredStateQueryKeys.user(userId),
    queryFn: () => getUser(apiClient, userId),
    enabled: userId.length > 0,
    retry: false
  });
  const keysQuery = useQuery({
    queryKey: desiredStateQueryKeys.serviceIdentityKeys(userId),
    queryFn: () => listServiceAccountIdentityKeys(apiClient, userId),
    enabled: userId.length > 0,
    retry: false
  });
  const statusMutation = useMutation({
    mutationFn: ({ keyId, enabled }: { keyId: string; enabled: boolean }) =>
      updateServiceAccountIdentityKeyStatus(apiClient, userId, keyId, { enabled }),
    onSuccess: async (key) => {
      setSuccessMessage(`${key.enabled ? "Enabled" : "Disabled"} ${keyLabel(key)}.`);
      setSelectedKey(key);
      await queryClient.invalidateQueries({ queryKey: desiredStateQueryKeys.serviceIdentityKeys(userId) });
    }
  });

  const keys = keysQuery.data ?? [];

  return (
    <DesiredStatePageFrame
      title={`${userQuery.data?.username ?? "User"} Service Identity Keys`}
      description="View service account identity keys and status. Private key material is never displayed."
      actions={
        <Link className="secondary-button" to={`/users/${userId}`}>
          Back to user
        </Link>
      }
    >
      <UserDetailTabs userId={userId} />
      {successMessage !== null ? <p className="success-message">{successMessage}</p> : null}
      {userQuery.error !== null ? <ErrorBlock title="User unavailable" error={userQuery.error} /> : null}
      {keysQuery.isLoading ? <LoadingBlock label="Loading service identity keys..." /> : null}
      {keysQuery.error !== null ? <ErrorBlock title="Service identity keys unavailable" error={keysQuery.error} /> : null}
      {keysQuery.data !== undefined && keys.length === 0 ? (
        <EmptyBlock title="No service identity keys" detail="No service identity keys was returned for this user." />
      ) : null}
      {keys.length > 0 ? (
        <ServiceIdentityKeysTable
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
      {selectedKey !== null ? <ServiceIdentityKeyDetail keyMetadata={selectedKey} /> : null}
    </DesiredStatePageFrame>
  );
}

function ServiceIdentityKeysTable({
  keys,
  selectedKeyId,
  onSelect,
  onToggle
}: {
  keys: ServiceAccountIdentityKey[];
  selectedKeyId: string | null;
  onSelect: (key: ServiceAccountIdentityKey) => void;
  onToggle: (key: ServiceAccountIdentityKey, enabled: boolean) => void;
}): ReactElement {
  const manageKeys=useCanManage("keys");
  return (
    <div className="table-wrap">
      <table className="data-table">
        <thead>
          <tr>
            <th>Name</th>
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
                  {!manageKeys ? null : key.enabled ? (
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

function ServiceIdentityKeyDetail({
  keyMetadata
}: {
  keyMetadata: ServiceAccountIdentityKey;
}): ReactElement {
  return (
    <article className="placeholder-card detail-card" aria-label="Service identity key detail">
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
          <dt>Algorithm</dt>
          <dd>{keyMetadata.algorithm ?? "not exposed"}</dd>
        </div>
        <div>
          <dt>Created</dt>
          <dd>{timestampDisplay(keyMetadata.created_at)}</dd>
        </div>
        <div>
          <dt>Last updated</dt>
          <dd>{timestampDisplay(keyMetadata.updated_at)}</dd>
        </div>
        <div>
          <dt>Private key material</dt>
          <dd>not exposed</dd>
        </div>
      </dl>
    </article>
  );
}

