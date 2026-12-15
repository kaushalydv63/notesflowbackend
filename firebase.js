const { initializeApp, cert, getApps } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");

let serviceAccount;

// Render Environment Variable
if (process.env.FIREBASE_SERVICE_ACCOUNT) {
    serviceAccount = JSON.parse(
        process.env.FIREBASE_SERVICE_ACCOUNT
    );
} else {
    // Local development
    serviceAccount = require("./firebase-service-account.json");
}

const firebaseApp = getApps().length
    ? getApps()[0]
    : initializeApp({
        credential: cert(serviceAccount)
    });

const firebaseAuth = getAuth(firebaseApp);

console.log("Firebase Admin SDK Connected Successfully!");

module.exports = {
    firebaseApp,
    firebaseAuth
};