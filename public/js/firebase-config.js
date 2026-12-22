/**
 * Firebase Web SDK Configuration (Public Client Config ONLY)
 *
 * SECURITY NOTICE:
 * - Replace placeholder values below with your actual Firebase Web App config.
 * - NEVER place Service Account Private Keys, Admin SDK credentials,
 *   or BOOTSTRAP_SECRET in this file or anywhere in frontend code.
 */
export const FIREBASE_CONFIG = {
  apiKey: "YOUR_FIREBASE_API_KEY",
  authDomain: "YOUR_FIREBASE_PROJECT_ID.firebaseapp.com",
  projectId: "YOUR_FIREBASE_PROJECT_ID",
  storageBucket: "YOUR_FIREBASE_PROJECT_ID.appspot.com",
  messagingSenderId: "YOUR_MESSAGING_SENDER_ID",
  appId: "YOUR_FIREBASE_APP_ID",
};

/**
 * Set to true ONLY when running locally against Firebase Emulator Suite.
 */
export const USE_FIREBASE_EMULATOR = false;

/**
 * Default Institution ID (multi-tenant isolation key).
 * Replace with your actual institution document ID after Super Admin bootstrap.
 */
export const DEFAULT_INSTITUTION_ID = "YOUR_INSTITUTION_ID";

export function isFirebaseConfigured() {
  return (
    FIREBASE_CONFIG.projectId &&
    !FIREBASE_CONFIG.projectId.startsWith("YOUR_") &&
    FIREBASE_CONFIG.apiKey &&
    !FIREBASE_CONFIG.apiKey.startsWith("YOUR_")
  );
}
