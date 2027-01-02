// SPDX-License-Identifier: Apache-2.0
// Weak-profile fixtures: a root-role account and a SCRAM-SHA-1-only account.
const adminDb = db.getSiblingDB("admin");

adminDb.createUser({
  user: "weak_root",
  pwd: "WeakRoot1",
  roles: [{ role: "root", db: "admin" }]
});

adminDb.createUser({
  user: "weak_sha1",
  pwd: "WeakSha1Pass1",
  mechanisms: ["SCRAM-SHA-1"],
  roles: [{ role: "read", db: "admin" }]
});
