import type { AdminUser, Invitation } from "./apiTypes";

export const EXPIRY_UNIT_SECONDS = { seconds: 1, minutes: 60, hours: 60 * 60, days: 24 * 60 * 60, years: 365 * 24 * 60 * 60 } as const;

function normalize(value: string) {
  return value.normalize("NFC").toLocaleLowerCase();
}

// Match every word, even if a name and a group are in different columns.
export function directorySearch(query: string) {
  const words = normalize(query.trim()).split(/\s+/).filter(Boolean);
  return (fields: (string | null)[]) => {
    if (!words.length) return true;
    const values = fields.map(field => normalize(field ?? ""));
    return words.every(word => values.some(value => value.includes(word)));
  };
}

export function accountFields(user: AdminUser) {
  return [user.display_name, user.username, user.email, user.invitation_label, ...user.groups];
}

export function invitationStatus(invitation: Invitation, now: number) {
  if (invitation.revoked) return "Revoked";
  if (invitation.expires_at <= now) return "Expired";
  if (invitation.use_count >= invitation.max_uses) return "Limit reached";
  if (invitation.use_count + (invitation.pending_count ?? 0) >= invitation.max_uses) return "In progress";
  return "Active";
}
