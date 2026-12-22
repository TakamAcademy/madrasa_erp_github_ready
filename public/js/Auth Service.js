/**
 * Role-Based Authentication Service (6 Panels)
 * Supports:
 *  A. Admin-created accounts (Cloud Functions)
 *  B. Self-registration (always starts as status: 'pending', role: 'guardian')
 */
import {
  createUserWithEmailAndPassword,
  signInWithEmailAndPassword,
  signOut,
  sendPasswordResetEmail,
  onAuthStateChanged,
} from "https://www.gstatic.com/firebasejs/10.14.1/firebase-auth.js";
import { initializeApp, deleteApp } from "https://www.gstatic.com/firebasejs/10.14.1/firebase-app.js";
import { getAuth } from "https://www.gstatic.com/firebasejs/10.14.1/firebase-auth.js";
import {
  doc,
  setDoc,
  getDoc,
  updateDoc,
  writeBatch,
  serverTimestamp,
} from "https://www.gstatic.com/firebasejs/10.14.1/firebase-firestore.js";

import { initFirebase } from "./firebase-init.js";
import { FIREBASE_CONFIG, DEFAULT_INSTITUTION_ID } from "./firebase-config.js";

export const ALLOWED_PANELS = Object.freeze([
  { key: "admin", labelBn: "অ্যাডমিন প্যানেল", roles: ["super_admin", "admin"] },
  { key: "teacher", labelBn: "শিক্ষক প্যানেল", roles: ["super_admin", "admin", "teacher"] },
  { key: "accountant", labelBn: "হিসাবরক্ষক প্যানেল", roles: ["super_admin", "admin", "accountant"] },
  { key: "guardian", labelBn: "অভিভাবক প্যানেল", roles: ["super_admin", "admin", "guardian"] },
  { key: "mushref", labelBn: "মুশরেফ প্যানেল", roles: ["super_admin", "admin", "mushref"] },
  { key: "gatekeeper", labelBn: "গেট পাস প্যানেল", roles: ["super_admin", "admin", "gatekeeper"] },
]);

/**
 * Self Registration — ALWAYS creates account in `pending` state.
 * Users cannot assign themselves admin role or active status.
 */
export async function selfRegister({ email, password, displayName, phone = "", institutionId = DEFAULT_INSTITUTION_ID }) {
  const { auth, db } = initFirebase();
  const cred = await createUserWithEmailAndPassword(auth, email, password);
  const uid = cred.user.uid;

  await setDoc(doc(db, "users", uid), {
    uid,
    email,
    displayName,
    phone,
    role: "guardian", // Fixed low-privilege default until Admin approves
    institutionId,
    assignedClassIds: [],
    linkedStudentIds: [],
    status: "pending",
    isDeleted: false,
    createdAt: serverTimestamp(),
    createdBy: uid,
    updatedAt: serverTimestamp(),
    updatedBy: uid,
  });

  // Immediately sign out pending user until Admin approves
  await signOut(auth);
  return { uid, status: "pending", message: "Registration submitted. Waiting for Admin approval." };
}

/**
 * Standard Email/Password Login with claim + Firestore profile verification.
 */
export async function loginWithEmail(email, password) {
  const { auth, db } = initFirebase();
  const cred = await signInWithEmailAndPassword(auth, email, password);
  const tokenResult = await cred.user.getIdTokenResult(true);
  const profileSnap = await getDoc(doc(db, "users", cred.user.uid));
  const profile = profileSnap.exists() ? profileSnap.data() : null;

  const status = tokenResult.claims.accountStatus || profile?.status || "pending";
  if (status !== "active") {
    await signOut(auth);
    throw new Error(`Account is currently '${status}'. Contact Admin for activation.`);
  }

  return {
    uid: cred.user.uid,
    email: cred.user.email,
    role: tokenResult.claims.role || profile?.role,
    institutionId: tokenResult.claims.institutionId || profile?.institutionId,
    assignedClassIds: tokenResult.claims.assignedClassIds || profile?.assignedClassIds || [],
    linkedStudentIds: tokenResult.claims.linkedStudentIds || profile?.linkedStudentIds || [],
    profile,
  };
}

export async function logoutUser() {
  const { auth } = initFirebase();
  await signOut(auth);
}

export async function requestPasswordReset(email) {
  const { auth } = initFirebase();
  await sendPasswordResetEmail(auth, email);
}

export function canAccessPanel(userRole, panelKey) {
  const panel = ALLOWED_PANELS.find((p) => p.key === panelKey);
  return Boolean(panel && panel.roles.includes(userRole));
}

export function watchAuthSession(callback) {
  const { auth, db } = initFirebase();
  return onAuthStateChanged(auth, async (user) => {
    if (!user) {
      callback(null);
      return;
    }
    const tokenResult = await user.getIdTokenResult();
    let profile = null;
    try {
      const profileSnap = await getDoc(doc(db, "users", user.uid));
      profile = profileSnap.exists() ? profileSnap.data() : null;
    } catch { /* ignore */ }

    callback({
      uid: user.uid,
      email: user.email,
      role: tokenResult.claims.role || profile?.role || null,
      institutionId: tokenResult.claims.institutionId || profile?.institutionId || null,
      accountStatus: tokenResult.claims.accountStatus || profile?.status || "pending",
      assignedClassIds: tokenResult.claims.assignedClassIds || profile?.assignedClassIds || [],
      linkedStudentIds: tokenResult.claims.linkedStudentIds || profile?.linkedStudentIds || [],
      profile,
    });
  });
}

// =========================================================================
// Admin User Management — Spark (Free) Plan Mode (No Cloud Functions needed)
// Uses a temporary secondary Firebase Auth app so Admin stays logged in.
// =========================================================================
export async function adminCreateUser({
  displayName,
  email,
  phone = "",
  role,
  institutionId,
  tempPassword = "",
  classTeacherOf = "",
  assignedClassIds = [],
  subjectIds = [],
}) {
  const { auth, db } = initFirebase();
  const adminUid = auth.currentUser?.uid || null;
  if (!adminUid) throw new Error("আগে অ্যাডমিন অ্যাকাউন্ট দিয়ে লগইন করুন।");

  const password = String(tempPassword || "").trim();
  if (password.length < 6) {
    throw new Error("অস্থায়ী পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে।");
  }

  const cleanAssigned = Array.isArray(assignedClassIds) ? [...new Set(assignedClassIds.filter(Boolean))] : [];
  const cleanClassTeacherOf = typeof classTeacherOf === "string" ? classTeacherOf.trim() : "";
  if (role === "teacher" && cleanClassTeacherOf && !cleanAssigned.includes(cleanClassTeacherOf)) {
    cleanAssigned.push(cleanClassTeacherOf);
  }
  const cleanSubjectIds = Array.isArray(subjectIds) ? [...new Set(subjectIds.filter(Boolean))] : [];

  const secondaryApp = initializeApp(FIREBASE_CONFIG, `admin_creator_${Date.now()}`);
  const secondaryAuth = getAuth(secondaryApp);
  let newUid = null;

  try {
    const cred = await createUserWithEmailAndPassword(secondaryAuth, email, password);
    newUid = cred.user.uid;
    await signOut(secondaryAuth);
  } finally {
    try { await deleteApp(secondaryApp); } catch { /* ignore */ }
  }

  await setDoc(doc(db, "users", newUid), {
    uid: newUid,
    email,
    displayName,
    phone,
    role,
    institutionId,
    assignedClassIds: cleanAssigned,
    classTeacherOf: role === "teacher" ? (cleanClassTeacherOf || null) : null,
    subjectIds: role === "teacher" ? cleanSubjectIds : [],
    linkedStudentIds: [],
    status: "active",
    isDeleted: false,
    createdAt: serverTimestamp(),
    createdBy: adminUid,
    updatedAt: serverTimestamp(),
    updatedBy: adminUid,
  });

  if (role === "teacher") {
    const batch = writeBatch(db);
    batch.set(doc(db, "teachers", newUid), {
      institutionId,
      userUid: newUid,
      name: displayName,
      email,
      phone,
      classTeacherOf: cleanClassTeacherOf || null,
      assignedClassIds: cleanAssigned,
      subjectIds: cleanSubjectIds,
      status: "active",
      isDeleted: false,
      createdAt: serverTimestamp(),
      createdBy: adminUid,
      updatedAt: serverTimestamp(),
      updatedBy: adminUid,
    }, { merge: true });

    if (cleanClassTeacherOf) {
      batch.set(doc(db, "classes", cleanClassTeacherOf), {
        classTeacherId: newUid,
        classTeacherName: displayName,
        updatedAt: serverTimestamp(),
        updatedBy: adminUid,
      }, { merge: true });
    }

    for (const sid of cleanSubjectIds) {
      batch.set(doc(db, "subjects", sid), {
        teacherId: newUid,
        teacherName: displayName,
        updatedAt: serverTimestamp(),
        updatedBy: adminUid,
      }, { merge: true });
    }

    await batch.commit();
  }

  return { ok: true, uid: newUid };
}

export async function adminApprovePendingUser({ targetUid, role, assignedClassIds = [], linkedStudentIds = [] }) {
  const { auth, db } = initFirebase();
  const adminUid = auth.currentUser?.uid || null;
  await updateDoc(doc(db, "users", targetUid), {
    role: role || "guardian",
    status: "active",
    assignedClassIds,
    linkedStudentIds,
    updatedAt: serverTimestamp(),
    updatedBy: adminUid,
  });
  return { ok: true, uid: targetUid };
}

export async function adminUpdateUserRoleAndStatus({ targetUid, role, status }) {
  const { auth, db } = initFirebase();
  const adminUid = auth.currentUser?.uid || null;
  const updates = {
    updatedAt: serverTimestamp(),
    updatedBy: adminUid,
  };
  if (role) updates.role = role;
  if (status) updates.status = status;
  await updateDoc(doc(db, "users", targetUid), updates);
  return { ok: true, uid: targetUid };
}

export async function callBootstrapSuperAdmin() {
  throw new Error("Bootstrap Super Admin requires Cloud Functions (Blaze plan). Create the first super_admin in Firebase Console.");
}