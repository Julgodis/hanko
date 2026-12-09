import { useState, type FormEvent } from "react";
import { Check, Copy, Mail, Plus } from "lucide-react";
import { PrivateValue } from "../components/PrivacyMode";
import { Credential } from "./Credential";
import { api, json, errorMessage } from "../lib/utils";
import type { Group, CreatedInvitation } from "../lib/apiTypes";
const EXPIRY_UNIT_SECONDS = { seconds: 1, minutes: 60, hours: 60 * 60, days: 24 * 60 * 60, years: 365 * 24 * 60 * 60 } as const;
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

export function InvitationEditor({ groups, previewReady, closeUserForm, onCreated }: {
  groups: Group[]; previewReady: boolean; closeUserForm: () => void; onCreated: () => Promise<void>;
}) {
  const [adminActionBusy, setAdminActionBusy] = useState(false);
  const [adminActionMessage, setAdminActionMessage] = useState("");
  const [copied, setCopied] = useState("");
  function openCreateUser() { setCreatedInvitation(null); setCopied(""); setAdminActionMessage(""); }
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
    expires_at: 1_793_109_600,
  } : null);
  const message = createdInvitation && invitationMessage(createdInvitation);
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
      await onCreated();
    } catch (createError) {
      setAdminActionMessage(errorMessage(createError, "create invitation"));
    } finally {
      setAdminActionBusy(false);
    }
  }
  async function copyValue(label: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(label);
      window.setTimeout(() => setCopied(""), 1600);
    } catch {
      setCopied(`${label}-failed`);
    }
  }
  return <>
      {createdInvitation && message ? <section className="created-client" role="status">
        <div className="created-title"><span><Check aria-hidden="true" /></span><div><h2>Invite link ready</h2><p>Anyone with this link can join until it expires or reaches its user limit.</p></div></div>
        <Credential label={<>Invite link · <PrivateValue>{createdInvitation.label}</PrivateValue></>} value={createdInvitation.enrollment_url} copied={copied === "invitation"} onCopy={() => copyValue("invitation", createdInvitation.enrollment_url)} />
        <details className="invitation-preview">
          <summary>Preview invitation message</summary>
          <p className="invitation-message">{message.text}</p>
          <button type="button" className="secondary-action invitation-handoff-action" onClick={() => copyValue("message", message.text)}>
            {copied === "message" ? <><Check aria-hidden="true" />Message copied</> : <><Copy aria-hidden="true" />Copy message</>}
          </button>
          {copied === "message-failed" && <p className="created-footnote">Select the message above and copy it manually.</p>}
        </details>
        {createdInvitation.email && <a className="secondary-action invitation-handoff-action" href={message.emailHref}><Mail aria-hidden="true" />Email this invite</a>}
        <p className="created-footnote">Expires {message.expiry}. The link is shown only now, so copy it before leaving this page.</p>
        <button className="client-list-action create-another-invite" type="button" onClick={openCreateUser}><Plus aria-hidden="true" /> Create another invite</button>
      </section> : <form className="client-form admin-create-form user-create-page" onSubmit={createInvitation}>
              <label className="admin-field"><span>Admin-only user label</span><input autoComplete="off" maxLength={80} value={invitationLabel} onChange={(event) => setInvitationLabel(event.target.value)} placeholder="Community event" required /><small>This label appears only in the administrator’s user list.</small></label>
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
              {groups.length > 0 && <fieldset className="admin-options"><legend>Groups <em>Optional</em></legend><div className="admin-choice-grid">{groups.map((group) => <label className="admin-check" key={group.id}><input type="checkbox" checked={userGroups.includes(group.name)} onChange={() => setUserGroups((current) => current.includes(group.name) ? current.filter((name) => name !== group.name) : [...current, group.name])} /><span><strong><PrivateValue>{group.display_name}</PrivateValue></strong></span></label>)}</div></fieldset>}
              {adminActionMessage && <p className="admin-message admin-message-error" role="alert">{adminActionMessage}</p>}
              <div className="client-form-actions"><button className="primary-action client-submit" type="submit" disabled={adminActionBusy || !validExpiry || !invitationLabel.trim() || !Number(effectiveMaxUses) || Number(effectiveMaxUses) > 500}>{adminActionBusy ? "Creating link…" : "Create invite link"}</button><button className="client-list-action" type="button" disabled={adminActionBusy} onClick={closeUserForm}>Cancel</button></div>
            </form>}
          </>;
}
