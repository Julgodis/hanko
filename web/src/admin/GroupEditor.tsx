import { useRef, useState, type FormEvent } from "react";
import { Pencil, Plus, Trash2 } from "lucide-react";
import { RecordTable } from "../components/RecordTable";
import { useMembershipDraft } from "./useMembershipDraft";
import { AccountIdentity, AccountStatus, EmailValue } from "./Directories";
import { useListFilter } from "./DirectoryList";
import { accountFields, directorySearch } from "../lib/directory";
import { PrivateValue } from "../components/PrivacyMode";
import { OPTIONAL_SCOPES as AVAILABLE_SCOPES, type Scope } from "../lib/scopes";
import { api, ApiError, json, errorMessage, logUiIssue } from "../lib/utils";
import type { Group, AdminUser } from "../lib/apiTypes";
type GroupClaimDraft = { claim_name: string; claim_value: string; required_scope: Scope };

export function GroupEditor({ group, users, closeGroupForm, onSaved, onMembersSaved, onReload, openEditUser }: {
  group: Group | null; users: AdminUser[]; closeGroupForm: () => void;
  onSaved: () => void; onMembersSaved: (group: Group, ids: Set<string>) => void; onReload: () => Promise<void>;
  openEditUser: (user: AdminUser, returnToGroup: boolean) => void;
}) {
  const editingGroupId = group?.id ?? "";
  const [adminActionBusy, setAdminActionBusy] = useState(false);
  const [adminActionMessage, setAdminActionMessage] = useState("");
  const [groupName, setGroupName] = useState(group?.name ?? "");
  const [groupDisplayName, setGroupDisplayName] = useState(group?.display_name ?? "");
  const [groupClaims, setGroupClaims] = useState<GroupClaimDraft[]>(() => group?.claims?.map(claim => ({ ...claim, claim_value: JSON.stringify(claim.claim_value) })) ?? []);
  const memberIds = users.filter(user => user.groups.includes(groupName)).map(user => user.id);
  const { selected: selectedIds, saved: savedIds, pending: pendingMembers, choose, reset } = useMembershipDraft(users, memberIds, user => user.id);
  const memberChangesDialog = useRef<HTMLDialogElement>(null);
  const memberList = useListFilter();
  const { query: groupMemberSearch, setQuery: setGroupMemberSearch, view: memberFilter, setView: setMemberFilter } = memberList;
  const memberFilterControl = useRef<HTMLSelectElement>(null);
  const [staleMembers, setStaleMembers] = useState(false);
  const [groupMembersBusy, setGroupMembersBusy] = useState(false);
  const [groupMembersError, setGroupMembersError] = useState("");
  const [groupMembersMessage, setGroupMembersMessage] = useState("");
  const matches = directorySearch(groupMemberSearch);
  const filteredGroupMembers = users.filter(user => {
    const selected = selectedIds.has(user.id);
    if (memberFilter === "selected" && !selected) return false;
    if (memberFilter === "unselected" && selected) return false;
    if (memberFilter === "changes" && selected === savedIds.has(user.id)) return false;
    return matches(accountFields(user));
  });

  function chooseMember(user: AdminUser, checked: boolean) {
    choose(user, checked);
    setGroupMembersMessage("");
    setGroupMembersError("");
    // Each membership filter removes the row as soon as its checkbox changes.
    if (memberFilter) memberFilterControl.current?.focus();
  }
  function updateGroupClaim(index: number, key: keyof GroupClaimDraft, value: string) {
    setGroupClaims((current) => current.map((claim, claimIndex) =>
      claimIndex !== index
        ? claim
        : key === "required_scope"
          ? { ...claim, required_scope: value as Scope }
          : { ...claim, [key]: value }));
  }
  async function reloadMembers() {
    setGroupMembersBusy(true);
    try {
      await onReload();
      setStaleMembers(false);
      setGroupMembersError("");
      setGroupMembersMessage("Members reloaded. Review your remaining changes before saving.");
    } catch (cause) {
      setGroupMembersError(errorMessage(cause, "reload group members"));
    } finally {
      setGroupMembersBusy(false);
    }
  }

  async function saveGroupMembers(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!group || staleMembers || groupMembersBusy || !pendingMembers.length) return;
    setGroupMembersBusy(true);
    setGroupMembersError("");
    setGroupMembersMessage("");
    try {
      await api(`/api/admin/groups/${encodeURIComponent(group.id)}/members`, {
        method: "PUT",
        body: json({ users: [...selectedIds], expected_users: memberIds }),
      });
      onMembersSaved(group, selectedIds);
      reset();
      if (memberFilter === "changes") setMemberFilter("");
      setGroupMembersMessage("Members saved.");
    } catch (saveError) {
      setStaleMembers(saveError instanceof ApiError && (saveError.status === 409 || saveError.code === "unknown user"));
      setGroupMembersError(errorMessage(saveError, "save group members"));
    } finally {
      setGroupMembersBusy(false);
    }
  }

  async function saveGroup(discardMemberChanges = false) {
    setAdminActionMessage("");
    let claimMappings: { claim_name: string; claim_value: unknown; required_scope: Scope }[];
    try {
      claimMappings = groupClaims
        .filter((claim) => claim.claim_name.trim() || claim.claim_value.trim())
        .map((claim) => ({
          claim_name: claim.claim_name.trim(),
          claim_value: JSON.parse(claim.claim_value),
          required_scope: claim.required_scope,
        }));
    } catch {
      logUiIssue("save group", new Error("Group claim value is not valid JSON"));
      setAdminActionMessage("Each group claim value must be valid JSON, such as \"member\" or [\"read\"].");
      return;
    }

    if (pendingMembers.length && !discardMemberChanges) {
      memberChangesDialog.current?.showModal();
      return;
    }
    memberChangesDialog.current?.close();
    setAdminActionBusy(true);
    try {
      await api(editingGroupId ? `/api/admin/groups/${encodeURIComponent(editingGroupId)}` : "/api/admin/groups", {
        method: editingGroupId ? "PUT" : "POST",
        body: json(editingGroupId
          ? { display_name: groupDisplayName.trim(), claims: claimMappings }
          : { name: groupName.trim(), display_name: groupDisplayName.trim(), claims: claimMappings }),
      });
      onSaved();
    } catch (saveError) {
      setAdminActionMessage(errorMessage(saveError, "save group"));
    } finally {
      setAdminActionBusy(false);
    }
  }
  return <section className="group-edit-page">
            <form className="client-form admin-create-form user-create-page" onSubmit={event => { event.preventDefault(); void saveGroup(); }}>
              <label className="admin-field"><span>Group name</span><input autoComplete="off" maxLength={80} value={groupName} onChange={(event) => setGroupName(event.target.value)} placeholder="media-users" required disabled={Boolean(editingGroupId)} /></label>
              <label className="admin-field"><span>Display name</span><input maxLength={120} value={groupDisplayName} onChange={(event) => setGroupDisplayName(event.target.value)} placeholder="Media users" required /></label>
              <fieldset className="admin-options admin-claims">
                <legend>Claims added for members <em>Optional</em></legend>
                <p className="admin-hint">These JSON values are added to matching members’ ID and access tokens when the required scope is requested. Quote string values, such as "media-user". If several groups provide the same claim, their values merge into a deduplicated array. Client-specific claim mappings take precedence.</p>
                {groupClaims.map((claim, index) => <div className="claim-editor group-claim-editor" key={index}>
                  <label className="admin-field"><span>Claim name</span><input value={claim.claim_name} onChange={(event) => updateGroupClaim(index, "claim_name", event.target.value)} placeholder="role" /></label>
                  <label className="admin-field"><span>JSON value</span><textarea value={claim.claim_value} onChange={(event) => updateGroupClaim(index, "claim_value", event.target.value)} placeholder='"media-user"' rows={2} /></label>
                  <label className="admin-field"><span>Required scope</span><select value={claim.required_scope} onChange={(event) => updateGroupClaim(index, "required_scope", event.target.value)}>{(["openid", ...AVAILABLE_SCOPES] as const).map((scope) => <option value={scope} key={scope}>{scope}</option>)}</select></label>
                  <button className="claim-remove" type="button" aria-label="Remove group claim" onClick={() => setGroupClaims((current) => current.filter((_, claimIndex) => claimIndex !== index))}><Trash2 aria-hidden="true" /></button>
                </div>)}
                <button className="add-claim" type="button" onClick={() => setGroupClaims((current) => [...current, { claim_name: "", claim_value: "", required_scope: "groups" }])}><Plus aria-hidden="true" /> Add group claim</button>
              </fieldset>
              {adminActionMessage && <p className="admin-message admin-message-error" role="alert">{adminActionMessage}</p>}
              <div className="client-form-actions"><button className="primary-action client-submit" type="submit" disabled={adminActionBusy || groupMembersBusy || !groupName.trim() || !groupDisplayName.trim()}>{adminActionBusy ? "Saving…" : editingGroupId ? "Save group" : "Create group"}</button><button className="client-list-action" type="button" disabled={adminActionBusy} onClick={closeGroupForm}>Cancel</button></div>
            </form>
            {editingGroupId && <section className="group-members-panel" aria-labelledby="group-members-heading">
              <dialog ref={memberChangesDialog} className="group-member-confirmation" aria-labelledby="member-changes-title">
                <h2 id="member-changes-title">Unsaved member changes</h2>
                <p>Saving the group now will discard these membership changes.</p>
                <ul>{pendingMembers.map(user => <li key={user.id}>
                  {selectedIds.has(user.id) ? "Add" : "Remove"} <PrivateValue>{user.display_name || user.username}</PrivateValue>
                </li>)}</ul>
                <div className="client-form-actions">
                  <button className="primary-action client-submit" type="button" autoFocus onClick={() => memberChangesDialog.current?.close()}>Keep editing</button>
                  <button className="client-list-action" type="button" onClick={() => void saveGroup(true)}>Save group only</button>
                </div>
              </dialog>
              <div className="group-members-toolbar">
                <div>
                  <h2 id="group-members-heading">Members <span>{selectedIds.size}</span></h2>
                  <p>Choose who belongs to this group. Changes take effect in newly issued tokens.</p>
                </div>
                <label className="admin-field group-member-search">
                  <span>Search users</span>
                  <input type="search" autoComplete="off" spellCheck={false} value={groupMemberSearch} onChange={event => setGroupMemberSearch(event.target.value)}
                    placeholder="Name, username, or email" disabled={groupMembersBusy} />
                </label>
              </div>
              {groupMembersError && <div className="admin-message admin-message-error" role="alert">
                <p>{groupMembersError}</p>
                {staleMembers && <button className="client-list-action" type="button" disabled={groupMembersBusy} onClick={reloadMembers}>
                  {groupMembersBusy ? "Reloading…" : "Reload members"}
                </button>}
              </div>}
              {groupMembersMessage && <p className="admin-message" role="status">{groupMembersMessage}</p>}
              {users.length === 0 ? <p className="admin-hint">No user accounts are available.</p> : <>
                <div className="member-review">
                  <label className="admin-field">
                    <select ref={memberFilterControl} aria-label="Filter members" value={memberFilter} onChange={event => setMemberFilter(event.target.value)} disabled={groupMembersBusy}>
                      <option value="">All users</option>
                      <option value="selected">Selected</option>
                      <option value="unselected">Unselected</option>
                      <option value="changes">Pending changes ({pendingMembers.length})</option>
                    </select>
                  </label>
                  {pendingMembers.length > 0 && !staleMembers && <button className="client-list-action" type="button" disabled={groupMembersBusy || adminActionBusy}
                    onClick={() => { reset(); setMemberFilter(""); setGroupMembersError(""); setGroupMembersMessage(""); memberFilterControl.current?.focus(); }}>
                    Reset changes
                  </button>}
                </div>
                {filteredGroupMembers.length === 0 ? <div className="directory-empty">
                  <p>No users match these filters.</p>
                  <button type="button" className="client-list-action" onClick={() => { setGroupMemberSearch(""); setMemberFilter(""); memberFilterControl.current?.focus(); }}>Clear filters</button>
                </div> : <RecordTable title="Group members" className="group-member-table" records={filteredGroupMembers} paging={memberList} rowKey={user => user.id}
                  columns={[
                    { label: "User", cell: user => <>
                      <AccountIdentity user={user} />
                      {user.invitation_label && <small><PrivateValue>{user.invitation_label}</PrivateValue></small>}
                    </> },
                    { label: "Email", cell: user => user.email ? <EmailValue email={user.email} /> : <span className="table-muted">—</span> },
                    { label: "Status", cell: user => <AccountStatus user={user} /> },
                    { label: "Member", cell: user => <label className="group-member-toggle">
                      <input type="checkbox" aria-label={`Toggle ${user.display_name || user.username} in ${groupDisplayName}`} checked={selectedIds.has(user.id)}
                        onChange={event => chooseMember(user, event.target.checked)}
                        disabled={adminActionBusy || groupMembersBusy || staleMembers} />
                      {selectedIds.has(user.id) !== savedIds.has(user.id) && <span>{selectedIds.has(user.id) ? "Add" : "Remove"}</span>}
                    </label> },
                  ]}
                  actions={user => <button className="client-list-action" type="button" onClick={() => openEditUser(user, true)} disabled={adminActionBusy || groupMembersBusy}>
                    <Pencil aria-hidden="true" />Edit claims
                  </button>}
                />}
              </>}
              <form className="group-members-actions" onSubmit={saveGroupMembers}>
                <p className="admin-hint">{selectedIds.size} {selectedIds.size === 1 ? "user is" : "users are"} selected. Per-user claims can override claims set above.</p>
                <button className="primary-action client-submit" type="submit" disabled={adminActionBusy || groupMembersBusy || staleMembers || !pendingMembers.length}>{groupMembersBusy ? "Saving members…" : "Save members"}</button>
              </form>
            </section>}
          </section>;
}
