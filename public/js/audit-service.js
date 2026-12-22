/**
 * Append-Only Audit Log Service
 * Writes immutable records to `audit_logs`.
 * Security rules block any update or delete on `audit_logs`.
 */
import { collection, addDoc, serverTimestamp } from "https://www.gstatic.com/firebasejs/10.14.1/firebase-firestore.js";
import { initFirebase } from "./firebase-init.js";

export async function logAuditEvent({
  institutionId,
  actorUid,
  actorRole,
  action,
  entityCollection,
  entityId = null,
  summary,
  before = null,
  after = null,
}) {
  const { db } = initFirebase();
  const ref = await addDoc(collection(db, "audit_logs"), {
    institutionId,
    actorUid,
    actorRole,
    action,
    entityCollection,
    entityId,
    summary,
    before,
    after,
    status: "logged",
    isDeleted: false,
    createdAt: serverTimestamp(),
    createdBy: actorUid,
    updatedAt: serverTimestamp(),
    updatedBy: actorUid,
  });
  return ref.id;
}
export const writeAuditLog = logAuditEvent;
