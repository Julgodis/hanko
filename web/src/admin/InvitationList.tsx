import { Ban, RefreshCw, Trash2 } from "lucide-react";
import { useEffect, useRef, useState, type Dispatch, type SetStateAction } from "react";
import { PrivateValue } from "../components/PrivacyMode";
import type { Invitation } from "../lib/apiTypes";
import { invitationStatus } from "../lib/directory";
import { api, errorMessage, json } from "../lib/utils";
import { AdminDialog } from "./AdminDialog";
import { EmailValue, GroupNames } from "./Directories";
import { DirectoryList, type ListFilterState } from "./DirectoryList";

type InviteAction = { invitation: Invitation; kind: "revoke" | "remove" };

function useInviteTime(invitations: Invitation[]) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    const next = invitations.reduce((earliest, invite) =>
      !invite.revoked && invite.expires_at > now ? Math.min(earliest, invite.expires_at) : earliest, Infinity);
    if (!Number.isFinite(next)) return;
    // Links may last seconds or years. Only re-render at an expiry boundary,
    // respecting the browser's signed 32-bit timeout limit.
    const timer = window.setTimeout(() => setNow(Date.now() / 1000), Math.min(next * 1000 - Date.now(), 2_147_483_647));
    return () => window.clearTimeout(timer);
  }, [invitations, now]);
  return now;
}

function InviteIdentity({ invitation }: { invitation: Invitation }) {
  return <>
    <strong><PrivateValue>{invitation.label}</PrivateValue></strong>
    <small>{invitation.email ? <EmailValue email={invitation.email} /> : "Anyone with the link"}</small>
  </>;
}

export function InvitationList({ invitations, setInvitations, filter }: {
  invitations: Invitation[]; setInvitations: Dispatch<SetStateAction<Invitation[]>>;
  filter: ListFilterState;
}) {
  const now = useInviteTime(invitations);
  const [action, setAction] = useState<InviteAction | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const feedback = useRef<HTMLParagraphElement>(null);
  const refreshRequest = useRef<AbortController | null>(null);
  const rows = invitations.map(invite => ({
    ...invite, groups: invite.groups ?? [], pending_count: invite.pending_count ?? 0, status: invitationStatus(invite, now),
  }));
  const revoking = action?.kind === "revoke";

  useEffect(() => {
    if (message) feedback.current?.focus();
  }, [message]);

  useEffect(() => () => refreshRequest.current?.abort(), []);

  function chooseAction(invitation: Invitation, kind: InviteAction["kind"]) {
    setError("");
    setMessage("");
    setAction({ invitation, kind });
  }

  function dismiss() {
    setAction(null);
    setError("");
  }

  async function refresh() {
    const request = new AbortController();
    refreshRequest.current = request;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const links = await api<Invitation[]>("/api/admin/invitations", { signal: request.signal });
      if (request.signal.aborted) return;
      setInvitations(links);
      setMessage("Invite links refreshed.");
    } catch (cause) {
      if (!request.signal.aborted) setError(errorMessage(cause, "refresh invite links"));
    } finally {
      refreshRequest.current = null;
      if (!request.signal.aborted) setBusy(false);
    }
  }

  async function confirmAction() {
    if (!action || busy) return;
    const id = action.invitation.id;
    const path = `/api/admin/invitations/${encodeURIComponent(id)}`;
    setBusy(true);
    setError("");
    try {
      if (revoking) {
        await api(`${path}/revoke`, { method: "POST", body: json({}) });
        setInvitations(current => current.map(invite => invite.id === id ? { ...invite, revoked: true, pending_count: 0 } : invite));
        setMessage("Invite link revoked. Its history is still available.");
      } else {
        await api(path, { method: "DELETE" });
        setInvitations(current => current.filter(invite => invite.id !== id));
        setMessage("Invite link removed.");
      }
      setAction(null);
    } catch (cause) {
      setError(errorMessage(cause, `${action.kind} invitation`));
    } finally {
      setBusy(false);
    }
  }

  return <>
    <DirectoryList
      title="Invite links" anchor="invite-links" className="invitation-table" records={rows} rowKey={invite => invite.id}
      filter={filter} searchHint="Label, email or group"
      fields={invite => [invite.label, invite.email, ...invite.groups]}
      views={{
        "Active": invite => invite.status === "Active",
        "In progress": invite => invite.status === "In progress",
        "Limit reached": invite => invite.status === "Limit reached",
        "Expired": invite => invite.status === "Expired",
        "Revoked": invite => invite.status === "Revoked",
      }}
      action={<button type="button" className="client-list-action" aria-label="Refresh invite links"
        onClick={refresh} disabled={busy}><RefreshCw aria-hidden="true" />{busy && !action ? "Refreshing…" : "Refresh"}</button>}
      feedback={<>
        {rows.some(invite => invite.status === "In progress") && <p className="admin-hint invite-hint">In progress means all remaining uses are reserved by people setting up their accounts.</p>}
        {message && <p className="admin-message" role="status" tabIndex={-1} ref={feedback}>{message}</p>}
        {!action && error && <p className="admin-message admin-message-error" role="alert">{error}</p>}
      </>}
      empty="No invite links yet."
      columns={[
        { label: "Invite", cell: invite => <InviteIdentity invitation={invite} /> },
        { label: "Groups", cell: invite => <GroupNames names={invite.groups} /> },
        { label: "Uses", cell: invite => <>
          <PrivateValue>{invite.use_count} of {invite.max_uses}</PrivateValue>
          {invite.pending_count > 0 && invite.status !== "Expired" && <small><PrivateValue>{invite.pending_count} in setup</PrivateValue></small>}
        </> },
        { label: "Expires", cell: invite => {
          const date = new Date(invite.expires_at * 1000);
          return <PrivateValue>{date.toLocaleDateString()}<small>{date.toLocaleTimeString()}</small></PrivateValue>;
        } },
        { label: "Status", cell: invite => <span className={`client-status${invite.status === "Active" ? "" : invite.status === "In progress" ? " pending" : " disabled"}`}>{invite.status}</span> },
      ]}
      actions={invite => <>
        {(invite.status === "Active" || invite.status === "In progress") && <button className="client-list-action" type="button"
          onClick={() => chooseAction(invite, "revoke")} disabled={busy}><Ban aria-hidden="true" />Revoke</button>}
        <button className="client-list-action client-remove-action" type="button" aria-label="Remove invite" title="Remove invite"
          onClick={() => chooseAction(invite, "remove")} disabled={busy}><Trash2 aria-hidden="true" /></button>
      </>}
    />
    {action && <AdminDialog title={revoking ? "Revoke invite link?" : "Remove invite link?"} busy={busy} onDismiss={dismiss}>
      <div className="invite-target">
        <InviteIdentity invitation={action.invitation} />
        <small>Created <PrivateValue>{new Date(action.invitation.created_at * 1000).toLocaleString()}</PrivateValue></small>
        {action.invitation.groups?.length ? <small>Groups · <GroupNames names={action.invitation.groups} /></small> : null}
      </div>
      <p>{revoking
        ? "This permanently stops new signups and unfinished setups. The invite and its usage history stay in the list."
        : "This permanently deletes the link, its history and any unfinished setups."} Completed accounts are unaffected.</p>
      {error && <p className="admin-message admin-message-error" role="alert">{error}</p>}
      <div className="client-form-actions">
        <button type="button" className="client-list-action" data-initial-focus disabled={busy} onClick={dismiss}>Cancel</button>
        <button type="button" className="primary-action" disabled={busy} onClick={confirmAction}>
          {revoking ? (busy ? "Revoking…" : "Revoke link") : (busy ? "Removing…" : "Remove link")}
        </button>
      </div>
    </AdminDialog>}
  </>;
}
