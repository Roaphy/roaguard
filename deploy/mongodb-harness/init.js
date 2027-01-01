// SPDX-License-Identifier: Apache-2.0
// Shared init hook for MongoDB harness containers: custom roaguardMonitor
// role (cluster monitor actions + viewUser, zero find) and scanner user.
// __SCAN_PASSWORD__ is substituted by the harness script.
const adminDb = db.getSiblingDB("admin");

adminDb.createRole({
  role: "roaguardMonitor",
  privileges: [
    {
      resource: { cluster: true },
      actions: [
        "getParameter",
        "serverStatus",
        "hostInfo",
        "getCmdLineOpts",
        "viewUser",
        "viewUsers"
      ]
    },
    {
      resource: { db: "*", collection: "*" },
      actions: ["viewUser"]
    }
  ],
  roles: []
});

adminDb.createUser({
  user: "roaguard_scan",
  pwd: "__SCAN_PASSWORD__",
  mechanisms: ["SCRAM-SHA-256"],
  roles: [{ role: "roaguardMonitor", db: "admin" }]
});
