import { useEffect, useRef, useState, type FormEvent } from "react";
import { Check, Copy, Mail, Plus } from "lucide-react";
import { PrivateValue } from "../components/PrivacyMode";
import { Credential, useCopy } from "./Credential";
import { api, json, errorMessage } from "../lib/utils";
import type { Group, CreatedInvitation } from "../lib/apiTypes";
import { EXPIRY_UNIT_SECONDS } from "../lib/directory";

type ExpiryUnit = keyof typeof EXPIRY_UNIT_SECONDS;
function invitationMessage(invitation: CreatedInvitation) {
  const subject = "Your Hanko invite";
  const expiry = new Date(invitation.expires_at * 1000).toLocaleString(undefined, {
    day: "numeric", month: "long", year: "numeric",
    hour: "numeric", minute: "2-digit", second: "2-digit", timeZoneName: "longOffset",
  });
  const body = `You have been invited to set up a Hanko account.\n\nUse this link before ${expiry}:\n${invitation.enrollment_url}`;
  const emailHref = `mailto:${encodeURIComponent(invitation.email ?? "")}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
  return { expiry, emailHref, text: `${subject}\n\n${body}` };
}

function InviteReady({ createdInvitation, onAnother }: { createdInvitation: CreatedInvitation; onAnother: () => void }) {
  const panel = useRef<HTMLElement>(null);
  const messageCopy = useCopy();
  const message = invitationMessage(createdInvitation);
  useEffect(() => { panel.current?.focus(); }, []);

  return <section className="created-client" ref={panel} tabIndex={-1} aria-labelledby="invite-created-title">
    <div className="created-title"><span><Check aria-hidden="true" /></span><div><h2 id="invite-created-title">Invite link ready</h2><p>Anyone with this link can join until it expires or reaches its user limit.</p></div></div>
    <Credential label="Invite link" detail={<PrivateValue>{createdInvitation.label}</PrivateValue>} value={createdInvitation.enrollment_url} />
    <details className="invitation-preview">
      <summary>Preview invitation message</summary>
      <p className="invitation-message">{message.text}</p>
      <button type="button" className="secondary-action invitation-handoff-action" onClick={() => messageCopy.copy(message.text)}>
        {messageCopy.state === "copied" ? <><Check aria-hidden="true" />Message copied</> : <><Copy aria-hidden="true" />Copy message</>}
      </button>
      {messageCopy.state === "failed" && <p className="created-footnote" role="alert">Select the message above and copy it manually.</p>}
    </details>
    {createdInvitation.email && <a className="secondary-action invitation-handoff-action" href={message.emailHref}><Mail aria-hidden="true" />Email this invite</a>}
    <p className="created-footnote">Expires {message.expiry}. The link is shown only now, so copy it before leaving this page.</p>
    <button className="client-list-action create-another-invite" type="button" onClick={onAnother}><Plus aria-hidden="true" /> Create another invite</button>
  </section>;
}

export function InvitationEditor({ groups, previewReady, closeUserForm }: {
  groups: Group[]; previewReady: boolean; closeUserForm: () => void;
}) {
  const [adminActionBusy, setAdminActionBusy] = useState(false);
  const [adminActionMessage, setAdminActionMessage] = useState("");
  const [invitationLabel, setInvitationLabel] = useState("");
  const [invitationEmail, setInvitationEmail] = useState("");
  const [invitationMaxUses, setInvitationMaxUses] = useState("1");
  const email = invitationEmail.trim() || null;
  const effectiveMaxUses = email ? "1" : invitationMaxUses;
  const [invitationExpiry, setInvitationExpiry] = useState("15");
  const [invitationExpiryUnit, setInvitationExpiryUnit] = useState<ExpiryUnit>("minutes");
  const maxExpiry = 10 * EXPIRY_UNIT_SECONDS.years / EXPIRY_UNIT_SECONDS[invitationExpiryUnit];
  const expiry = Number(invitationExpiry);
  const validExpiry = Number.isInteger(expiry) && expiry >= 1 && expiry <= maxExpiry;
  const expiryRange = `1–${maxExpiry} ${invitationExpiryUnit}`;
  const [userGroups, setUserGroups] = useState<string[]>([]);
  const [createdInvitation, setCreatedInvitation] = useState<CreatedInvitation | null>(previewReady ? {
    id: "inv_preview_ready",
    label: "Studio team",
    email: "person@example.com",
    enrollment_url: "https://id.example.com/enroll/sample-invite-token",
    expires_at: Math.floor(Date.now() / 1000) + 900,
  } : null);
  async function createInvitation(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setAdminActionBusy(true);
    setAdminActionMessage("");
    setCreatedInvitation(null);
    const label = invitationLabel.trim();
    try {
      const invitation = await api<Omit<CreatedInvitation, "label" | "email">>("/api/admin/invitations", {
        method: "POST",
        body: json({
          label,
          email,
          max_uses: Number(effectiveMaxUses),
          expires_in: expiry,
          expires_unit: invitationExpiryUnit,
          groups: userGroups,
        }),
      });
      setCreatedInvitation({ ...invitation, label, email });
      setInvitationLabel("");
      setInvitationEmail("");
      setInvitationMaxUses("1");
      setInvitationExpiry("15");
      setInvitationExpiryUnit("minutes");
      setUserGroups([]);
    } catch (createError) {
      setAdminActionMessage(errorMessage(createError, "create invitation"));
    } finally {
      setAdminActionBusy(false);
    }
  }
  if (createdInvitation) {
    return <InviteReady createdInvitation={createdInvitation} onAnother={() => setCreatedInvitation(null)} />;
  }
  return <form className="client-form admin-create-form user-create-page" onSubmit={createInvitation}>
    <label className="admin-field"><span>Admin-only user label</span><input autoComplete="off" maxLength={80} value={invitationLabel} onChange={(event) => setInvitationLabel(event.target.value)} placeholder="Community event" required /><small>Only administrators see this label in the account and invite lists.</small></label>
    <label className="admin-field"><span>Email recipient <em>Optional</em></span><input type="email" autoComplete="email" maxLength={320} value={invitationEmail} onChange={(event) => setInvitationEmail(event.target.value)} placeholder="person@example.com" /><small>Add an address to make this a one-use email invitation. You can open a prefilled email after creating it.</small></label>
    <div className="invitation-settings">
      <label className="admin-field"><span>User limit</span><input type="number" min={1} max={500} value={effectiveMaxUses} onChange={(event) => setInvitationMaxUses(event.target.value)} disabled={Boolean(email)} required /><small>{email ? "Email invitations are limited to one user." : "How many accounts can use this link?"}</small></label>
      <div className="invitation-expiry-setting">
        <div className="invitation-expiry-fields">
          <label className="admin-field">
            <span>Link expires in</span>
            <input type="number" min={1} max={maxExpiry} value={invitationExpiry} onChange={(event) => setInvitationExpiry(event.target.value)} aria-invalid={!validExpiry} aria-describedby="invitation-expiry-range" required />
          </label>
          <label className="admin-field"><span>Unit</span><select value={invitationExpiryUnit} onChange={(event) => setInvitationExpiryUnit(event.target.value as ExpiryUnit)}><option value="seconds">Seconds</option><option value="minutes">Minutes</option><option value="hours">Hours</option><option value="days">Days</option><option value="years">Years</option></select></label>
        </div>
        <small id="invitation-expiry-range" aria-live="polite">{validExpiry ? `Range: ${expiryRange}.` : `Enter ${expiryRange}.`}</small>
      </div>
    </div>
    {groups.length > 0 && <fieldset className="admin-options">
      <legend>Groups <em>Optional</em></legend>
      <p className="admin-hint">Everyone who joins through this link will be added to the selected groups.</p>
      <div className="admin-choice-grid">{groups.map(group => <label className="admin-check" key={group.id}>
        <input type="checkbox" aria-label={`${group.display_name} ${group.name}`} checked={userGroups.includes(group.name)}
          onChange={() => setUserGroups(current => current.includes(group.name)
            ? current.filter(name => name !== group.name) : [...current, group.name])} />
        <span>
          <strong><PrivateValue>{group.display_name}</PrivateValue></strong>
          <small><PrivateValue>{group.name}</PrivateValue></small>
        </span>
      </label>)}</div>
    </fieldset>}
    {adminActionMessage && <p className="admin-message admin-message-error" role="alert">{adminActionMessage}</p>}
    <div className="client-form-actions"><button className="primary-action client-submit" type="submit" disabled={adminActionBusy || !validExpiry || !invitationLabel.trim() || !Number(effectiveMaxUses) || Number(effectiveMaxUses) > 500}>{adminActionBusy ? "Creating link…" : "Create invite link"}</button><button className="client-list-action" type="button" disabled={adminActionBusy} onClick={closeUserForm}>Cancel</button></div>
  </form>;
}
