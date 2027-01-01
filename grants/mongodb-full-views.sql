-- SPDX-License-Identifier: Apache-2.0
-- roaguard least-privilege scanner setup for MongoDB 6.0 / 7.0 / 8.0 / 9.0 (Mode B / full: identical custom role).
-- Run with mongosh against the admin database as an administrator.
--
-- Security model:
--   - Custom role roaguardMonitor with cluster monitor actions only
--     (getParameter, serverStatus, hostInfo, getCmdLineOpts) plus viewUser
--     for usersInfo. ZERO find privileges anywhere: the scanner can never
--     read application collections.
--   - usersInfo is always requested with showCredentials:false and
--     showCustomData:false, and the collector strips credential fields at
--     collection time regardless.
--   - Direct connections only (the collector uses SetDirect): the scanner
--     authenticates to one member/mongos at a time.
--   - Replace the password interactively; never commit it.

db = db.getSiblingDB("admin");

db.createRole({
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

db.createUser({
  user: "roaguard_scan",
  pwd: "REPLACE_INTERACTIVELY",
  mechanisms: ["SCRAM-SHA-256"],
  roles: [{ role: "roaguardMonitor", db: "admin" }]
});

// NOTE: the { db: "*", collection: "*" } viewUser resource makes usersInfo
// with forAllDBs:true return users from every database the role can view.
// If your server version rejects wildcard resources, replace it with one
// { db: "<db>", collection: "" } viewUser privilege per database to audit.
