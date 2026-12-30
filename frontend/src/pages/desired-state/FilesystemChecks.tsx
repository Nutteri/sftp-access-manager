import { useMutation, useQuery } from "@tanstack/react-query";
import { useState, type ReactElement } from "react";
import { Link } from "react-router-dom";
import { listUsers } from "../../api/operations";
import { usePrincipal } from "../../principal/PrincipalContext";
import { InlineMutationError } from "./DesiredStateShared";
import { desiredStateQueryKeys } from "./queryKeys";

type Status = "compliant" | "unexpected_access" | "missing_access" | "indeterminate";
type Report = {
  checked_at: string;
  user_id: string;
  username: string;
  job_id: string | null;
  permission: string | null;
  status: Status;
  operations: { operation: string; expected: boolean; observed: boolean | null; status: Status; explanation: string }[];
};

function Finding({ status }: { status: Status }): ReactElement {
  const tone = { compliant: "healthy", unexpected_access: "failed", missing_access: "warning", indeterminate: "unknown" };
  return <span className={"readiness-badge " + tone[status]}>{status.replaceAll("_", " ")}</span>;
}

function Result({ report }: { report: Report }): ReactElement {
  return (
    <article className="placeholder-card">
      <div className="form-actions">
        <strong>{report.username}</strong>
        <Finding status={report.status} />
        <span>Desired permission · {report.permission ?? "None"}</span>
        <time dateTime={report.checked_at}>{new Date(report.checked_at).toLocaleString()}</time>
        {report.job_id ? <Link to={"/jobs/" + encodeURIComponent(report.job_id)}>Review job</Link> : <span>On demand</span>}
      </div>
      <div className="table-wrap">
        <table className="data-table">
          <thead><tr><th>Operation</th><th>Expected</th><th>Observed</th><th>Result</th><th>Source</th></tr></thead>
          <tbody>{report.operations.map(op => <tr key={op.operation}>
            <td>{op.operation}</td>
            <td>{op.expected ? "Allow" : "Deny"}</td>
            <td>{op.observed === null ? "Unknown" : op.observed ? "Allow" : "Deny"}</td>
            <td><Finding status={op.status} /></td>
            <td>{op.explanation}</td>
          </tr>)}</tbody>
        </table>
      </div>
    </article>
  );
}

export function FilesystemChecks({ folderId }: { folderId: string }): ReactElement {
  const { apiClient } = usePrincipal();
  const [open, setOpen] = useState(false);
  const [user, setUser] = useState("");
  const endpoint = "/folders/" + encodeURIComponent(folderId) + "/filesystem-access";
  const history = useQuery({
    queryKey: ["filesystem-access", folderId], enabled: open, retry: false,
    queryFn: () => apiClient.request<Report[]>(endpoint)
  });
  const users = useQuery({
    queryKey: desiredStateQueryKeys.users, enabled: open && history.isSuccess, retry: false,
    queryFn: () => listUsers(apiClient)
  });
  const check = useMutation({
    mutationFn: () => apiClient.request<Report>(endpoint + "/" + encodeURIComponent(user), { method: "POST" }),
    onSuccess: () => history.refetch()
  });
  const reports = history.data ?? [];
  const current = check.data ?? reports[0];
  const recent = reports.filter(item => item.checked_at !== current?.checked_at || item.user_id !== current?.user_id);
  return (
    <section className="detail-section" aria-label="Filesystem access">
      <div className="form-actions">
        <h3>Filesystem access</h3>
        <button className="secondary-button" aria-expanded={open} onClick={() => setOpen(!open)}>
          {open ? "Hide checks" : "View checks"}
        </button>
      </div>
      {open && <>
        <p>These checks compare directory permissions with managed grants. SELinux, SFTP restrictions and existing sessions are outside this assessment.</p>
        <InlineMutationError error={history.error ?? users.error ?? check.error} />
        {history.isSuccess && <div className="form-panel">
          <div className="form-actions">
            <label>Managed user
              <select value={user} disabled={check.isPending} onChange={event => { setUser(event.target.value); check.reset(); }}>
                <option value="">Select a user</option>
                {users.data?.map(item => <option key={item.id} value={item.id}>{item.username}</option>)}
              </select>
            </label>
            <button className="primary-button" disabled={!user || check.isPending} onClick={() => check.mutate()}>
              {check.isPending ? "Checking…" : "Verify access"}
            </button>
            <button className="secondary-button" disabled={history.isFetching || check.isPending}
              onClick={() => { check.reset(); void history.refetch(); }}>Refresh checks</button>
          </div>
        </div>}
        {history.isLoading && <p>Loading checks…</p>}
        {current ? <Result report={current} /> : history.isSuccess && <p>No recorded checks.</p>}
        {recent.length > 0 && <details>
          <summary>Earlier checks ({recent.length})</summary>
          {recent.map(item => <Result key={item.checked_at + item.user_id} report={item} />)}
        </details>}
      </>}
    </section>
  );
}
