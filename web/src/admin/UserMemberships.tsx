import { Users } from "lucide-react";
import { useState } from "react";
import { PrivateValue } from "../components/PrivacyMode";
import type { AdminUser, Group } from "../lib/apiTypes";
import { directorySearch } from "../lib/directory";
import { api, ApiError, errorMessage, json } from "../lib/utils";
import { AdminDialog } from "./AdminDialog";
import { useMembershipDraft } from "./useMembershipDraft";

type Props = {
  user: AdminUser;
  groups: Group[];
  disabled: boolean;
  onSaved: (names: string[]) => void;
  onReload: () => Promise<void>;
};

export function UserMemberships({ user, groups, disabled, onSaved, onReload }: Props) {
  const [open, setOpen] = useState(false);
  const [saved, setSaved] = useState(false);
  return <section className="user-memberships" aria-labelledby="membership-title">
    <div className="client-list-heading">
      <h2 id="membership-title">Group memberships <span>{user.groups.length}</span></h2>
      {groups.length > 0 && <button className="client-list-action" type="button" disabled={disabled}
        onClick={() => { setOpen(true); setSaved(false); }}><Users aria-hidden="true" />Manage groups</button>}
    </div>
    {user.groups.length > 0 ? <ul className="membership-names">
      {user.groups.map(name => <li key={name}><PrivateValue>{name}</PrivateValue></li>)}
    </ul> : <p className="admin-hint">{groups.length ? "This account belongs to no groups." : "Create a group to assign this account to it."}</p>}
    {saved && <p className="passkey-feedback passkey-feedback-success" role="status">Group memberships saved.</p>}
    {open && <MembershipDialog user={user} groups={groups} onReload={onReload}
      onDismiss={() => setOpen(false)}
      onSaved={names => { onSaved(names); setSaved(true); setOpen(false); }} />}
  </section>;
}

function MembershipDialog({ user, groups, onSaved, onReload, onDismiss }: Omit<Props, "disabled"> & { onDismiss: () => void }) {
  const [query, setQuery] = useState("");
  const { selected, pending: changes, choose } = useMembershipDraft(groups, user.groups, group => group.name);
  const [busy, setBusy] = useState(false);
  const [stale, setStale] = useState(false);
  const [error, setError] = useState("");
  const [reloaded, setReloaded] = useState(false);
  const matches = directorySearch(query);
  const visible = groups.filter(group => matches([group.name, group.display_name]));

  async function save() {
    if (busy || stale || !changes.length) return;
    const names = [...selected].sort();
    setError("");
    setBusy(true);
    try {
      await api(`/api/admin/users/${encodeURIComponent(user.id)}/groups`, {
        method: "PUT", body: json({ groups: names, expected_groups: user.groups }),
      });
      onSaved(names);
    } catch (cause) {
      setStale(cause instanceof ApiError && (cause.status === 409 || cause.code === "unknown group"));
      setError(errorMessage(cause, "save group memberships"));
    } finally {
      setBusy(false);
    }
  }

  async function reload() {
    setBusy(true);
    try {
      await onReload();
      setStale(false);
      setError("");
      setReloaded(true);
    } catch (cause) {
      setError(errorMessage(cause, "reload group memberships"));
    } finally {
      setBusy(false);
    }
  }

  return <AdminDialog title="Manage groups" busy={busy} onDismiss={onDismiss}>
    <p>Memberships for <PrivateValue>{user.display_name || user.username}</PrivateValue> can change application access and claims in newly issued tokens.</p>
    <label className="admin-field">
      <span className="sr-only">Search groups</span>
      <input type="search" data-initial-focus autoComplete="off" spellCheck={false} value={query} placeholder="Find a group"
        onChange={event => setQuery(event.target.value)} />
    </label>
    <fieldset className="membership-choices" disabled={busy || stale}>
      <legend className="sr-only">Group choices</legend>
      {visible.length === 0 && <p>No groups match your search.</p>}
      {visible.map(group => <label key={group.id} className="admin-check">
        <input type="checkbox" checked={selected.has(group.name)} aria-label={`${group.display_name} ${group.name}`}
          onChange={event => { choose(group, event.target.checked); setError(""); setReloaded(false); }} />
        <span>
          <strong><PrivateValue>{group.display_name}</PrivateValue></strong>
          <small><PrivateValue>{group.name}</PrivateValue></small>
        </span>
      </label>)}
    </fieldset>
    <div className="membership-review" aria-live="polite">
      <strong>{selected.size} selected</strong>
      {changes.length > 0 && <ul>{changes.map(group => <li key={group.id}>
        {selected.has(group.name) ? "Add" : "Remove"} <PrivateValue>{group.name}</PrivateValue>
      </li>)}</ul>}
    </div>
    {reloaded && <p role="status">Groups reloaded. Review your remaining changes before saving.</p>}
    {error && <p className="admin-message admin-message-error" role="alert">{error}</p>}
    <div className="client-form-actions">
      <button className="client-list-action" type="button" disabled={busy} onClick={onDismiss}>Cancel</button>
      {stale
        ? <button className="primary-action" type="button" disabled={busy} onClick={reload}>{busy ? "Reloading…" : "Reload groups"}</button>
        : <button className="primary-action" type="button" disabled={!changes.length || busy} onClick={save}>{busy ? "Saving…" : "Save groups"}</button>}
    </div>
  </AdminDialog>;
}
