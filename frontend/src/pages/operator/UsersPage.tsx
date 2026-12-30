import { useQuery } from "@tanstack/react-query";
import type { ReactElement } from "react";

import { getFleetReadiness, getFleetWorkflows, listUsers } from "../../api/operations";
import type { SftpAccountReadinessSummary, User, UserWorkflowSummary } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import {
  DetailLink,
  EmptyPanel,
  ErrorPanel,
  issueCount,
  LoadingPanel,
  OperatorPageFrame,
  ReadinessBadge
} from "./OperatorShared";
import { operatorQueryKeys } from "./operatorQueryKeys";

export function UsersPage(): ReactElement {
  const { apiClient } = usePrincipal();
  const usersQuery = useQuery({
    queryKey: operatorQueryKeys.users,
    queryFn: () => listUsers(apiClient),
    retry: false
  });
  const readinessQuery = useQuery({
    queryKey: operatorQueryKeys.readiness,
    queryFn: () => getFleetReadiness(apiClient),
    retry: false
  });
  const workflowsQuery = useQuery({
    queryKey: operatorQueryKeys.workflows,
    queryFn: () => getFleetWorkflows(apiClient),
    retry: false
  });

  const users = usersQuery.data;
  const readinessByUser = new Map((readinessQuery.data?.users ?? []).map((row) => [row.user_id, row]));
  const workflowsByUser = new Map((workflowsQuery.data?.users ?? []).map((row) => [row.user_id, row]));

  return (
    <OperatorPageFrame
      title="Managed Users"
      description="Caller-visible managed SFTP users with readiness and workflow indicators."
    >
      {usersQuery.isLoading ? <LoadingPanel label="Loading managed users..." /> : null}
      {usersQuery.error !== null ? <ErrorPanel title="Users unavailable" error={usersQuery.error} /> : null}
      {users !== undefined && users.length === 0 ? (
        <EmptyPanel title="No users" detail="No managed users were returned by the backend." />
      ) : null}
      {users !== undefined && users.length > 0 ? (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Username</th>
                <th>Status summary</th>
                <th>Readiness</th>
                <th>Issues</th>
                <th>Pending workflow</th>
                <th>Role count</th>
              </tr>
            </thead>
            <tbody>
              {users.map((user) => (
                <UserRow
                  key={user.id}
                  user={user}
                  readiness={readinessByUser.get(user.id)}
                  workflow={workflowsByUser.get(user.id)}
                />
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </OperatorPageFrame>
  );
}

function UserRow({
  user,
  readiness,
  workflow
}: {
  user: User;
  readiness: SftpAccountReadinessSummary | undefined;
  workflow: UserWorkflowSummary | undefined;
}): ReactElement {
  return (
    <tr>
      <td>
        <DetailLink to={`/users/${user.id}`}>{user.username}</DetailLink>
      </td>
      <td>{user.enabled ? "enabled" : "disabled"}</td>
      <td>{readiness !== undefined ? <ReadinessBadge status={readiness.overall_status} /> : "not available"}</td>
      <td>{readiness !== undefined ? issueCount(readiness.blocking_issue_count, readiness.warning_count) : "n/a"}</td>
      <td>
        {workflow !== undefined
          ? `${workflow.next_step_count} actions · ${workflow.issue_count} issues · ${workflow.priority}`
          : "not available"}
      </td>
      <td>not exposed</td>
    </tr>
  );
}
