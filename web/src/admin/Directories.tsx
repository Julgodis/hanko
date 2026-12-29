import { ArrowDown, Pencil, Plus, Trash2 } from "lucide-react";
import type { Ref } from "react";
import { PrivateValue } from "../components/PrivacyMode";
import type { AdminUser, Client, Group } from "../lib/apiTypes";
import { accountFields } from "../lib/directory";
import { DirectoryList, type ListFilterState } from "./DirectoryList";

export function AccountIdentity({ user }: { user: AdminUser }) {
  return <>
    <strong><PrivateValue>{user.display_name || user.username}</PrivateValue></strong>
    {user.display_name && user.username !== user.display_name &&
      <small><code className="table-id"><PrivateValue>{user.username}</PrivateValue></code></small>}
  </>;
}

export function EmailValue({ email }: { email: string }) {
  const at = email.lastIndexOf("@") + 1;
  return <PrivateValue>{email.slice(0, at)}<wbr />{email.slice(at)}</PrivateValue>;
}

export function AccountStatus({ user }: { user: AdminUser }) {
  return <span className={`client-status${user.disabled ? " disabled" : ""}`}>
    {user.disabled ? "Disabled" : user.is_admin ? "Administrator" : "Active"}
  </span>;
}

export function GroupNames({ names }: { names: string[] }) {
  return names.length ? <PrivateValue>{names.join(", ")}</PrivateValue> : <span className="table-muted">—</span>;
}

export function AccountList({ users, filter, onEdit, onInvite }: {
  users: AdminUser[]; filter: ListFilterState; onEdit: (user: AdminUser) => void; onInvite: () => void;
}) {
  return <DirectoryList
    title="Accounts" className="user-table" records={users} rowKey={user => user.id}
    filter={filter} searchHint="Name, email, group or label" fields={accountFields}
    action={<div className="directory-actions">
      <a className="directory-jump" href="#invite-links">Invite links<ArrowDown aria-hidden="true" /></a>
      <button className="client-add-action" type="button" onClick={onInvite}><Plus aria-hidden="true" />Create an invite</button>
    </div>}
    views={{
      "Administrators": user => user.is_admin,
      "Enabled": user => !user.disabled,
      "Disabled": user => user.disabled,
      "No groups": user => !user.groups.length,
    }}
    empty="No accounts found."
    columns={[
      { label: "User", cell: user => <AccountIdentity user={user} /> },
      { label: "Email", cell: user => user.email ? <EmailValue email={user.email} /> : <span className="table-muted">—</span> },
      { label: "Groups", cell: user => <GroupNames names={user.groups} /> },
      { label: "Invite label", cell: user => user.invitation_label ? <PrivateValue>{user.invitation_label}</PrivateValue> : <span className="table-muted">—</span> },
      { label: "Status", cell: user => <AccountStatus user={user} /> },
    ]}
    actions={user => <button className="client-list-action" type="button" onClick={() => onEdit(user)}>
      <Pencil aria-hidden="true" />Edit user
    </button>}
  />;
}

export function ClientList({ clients, filter, onCreate, onEdit }: {
  clients: Client[]; filter: ListFilterState; onCreate: () => void; onEdit: (client: Client) => void;
}) {
  return <DirectoryList
    title="Registered clients" className="client-table" records={clients} rowKey={client => client.client_id}
    filter={filter} searchHint="Name, ID, URL or scope"
    fields={client => [client.name, client.client_id, ...client.redirect_uris, ...client.post_logout_redirect_uris, ...client.scopes, ...client.allowed_groups]}
    views={{
      "Enabled": client => client.enabled,
      "Disabled": client => !client.enabled,
      "Public": client => client.client_type === "public",
      "Confidential": client => client.client_type === "confidential",
    }}
    action={<button className="client-add-action" type="button" onClick={onCreate}><Plus aria-hidden="true" />Add a client</button>}
    empty="No clients have been added yet."
    columns={[
      { label: "Application", cell: client => <>
        <strong><PrivateValue>{client.name}</PrivateValue></strong>
        <small><code className="table-id"><PrivateValue>{client.client_id}</PrivateValue></code></small>
      </> },
      { label: "Type", cell: client => <>
        {client.client_type === "public" ? "Public" : "Confidential"}
        <small>{client.token_endpoint_auth_method} · PKCE {client.pkce_policy}</small>
      </> },
      { label: "Scopes", cell: client => <div className="client-scope-list" aria-label={`Enabled scopes: ${client.scopes.join(", ")}`}>
        {client.scopes.map(scope => <span className="client-scope-chip" key={scope}>{scope}</span>)}
      </div> },
      { label: "Users", cell: client => client.user_count ?? 0 },
      { label: "Status", cell: client => <span className={client.enabled ? "client-status" : "client-status disabled"}>
        {client.enabled ? "Enabled" : "Disabled"}
      </span> },
    ]}
    actions={client => <button className="client-list-action" type="button" onClick={() => onEdit(client)}><Pencil aria-hidden="true" />Edit</button>}
  />;
}

export function GroupList({ groups, filter, onCreate, onEdit, onDelete, deletingId, error, addButton }: {
  groups: Group[]; filter: ListFilterState; onCreate: () => void; onEdit: (group: Group) => void;
  onDelete: (group: Group) => void; deletingId: string; error: string; addButton: Ref<HTMLButtonElement>;
}) {
  return <DirectoryList
    title="Groups" className="group-table" records={groups} rowKey={group => group.id}
    filter={filter} searchHint="Name or claim"
    fields={group => [group.name, group.display_name, ...(group.claims ?? []).map(claim => claim.claim_name)]}
    views={{
      "With members": group => group.member_count > 0,
      "No members": group => group.member_count === 0,
      "With claims": group => Boolean(group.claims?.length),
      "No claims": group => !group.claims?.length,
    }}
    action={<button ref={addButton} className="client-add-action" type="button" onClick={onCreate}><Plus aria-hidden="true" />Add a group</button>}
    feedback={error && <p className="admin-message admin-message-error" role="alert">{error}</p>}
    empty="No groups have been created."
    columns={[
      { label: "Group", cell: group => <>
        <strong><PrivateValue>{group.display_name}</PrivateValue></strong>
        <small><code className="table-id"><PrivateValue>{group.name}</PrivateValue></code></small>
      </> },
      { label: "Claims", cell: group => group.claims?.length ? group.claims.map(claim => claim.claim_name).join(", ") : <span className="table-muted">—</span> },
      { label: "Members", cell: group => <PrivateValue>{group.member_count}</PrivateValue> },
    ]}
    actions={group => <>
      <button className="client-list-action" type="button" disabled={Boolean(deletingId)} onClick={() => onEdit(group)}>
        <Pencil aria-hidden="true" />Edit
      </button>
      <button className="client-list-action client-remove-action" type="button" disabled={Boolean(deletingId)} onClick={() => onDelete(group)}>
        <Trash2 aria-hidden="true" />{deletingId === group.id ? "Deleting…" : "Delete"}
      </button>
    </>}
  />;
}
