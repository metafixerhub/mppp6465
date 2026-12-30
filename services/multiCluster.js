// Multi-cluster MongoDB helper for metafixerhud-payments
// Connects to clusters 1-10 using connection strings provided in
// MONGODB_CLUSTER_URIS as a comma-separated list (index 1 = first entry).

const mongoose = require('mongoose');

const clusterUris = (process.env.MONGODB_CLUSTER_URIS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

const connections = new Map();

async function getClusterConnection(index) {
  if (!Number.isInteger(index) || index < 1 || index > clusterUris.length) return null;
  const uri = clusterUris[index - 1];

  if (connections.has(index)) {
    const conn = connections.get(index);
    if (conn.readyState === 1) return conn;
    try {
      await conn.close();
    } catch (e) {}
    connections.delete(index);
  }

  const conn = await mongoose.createConnection(uri, {
    serverSelectionTimeoutMS: 8000,
  }).asPromise();

  connections.set(index, conn);
  return conn;
}

async function getClusterStats(index) {
  const conn = await getClusterConnection(index);
  if (!conn) throw new Error(`Cluster ${index} not configured`);

  const admin = conn.db.admin();
  const dbs = await admin.listDatabases();
  const systemDbs = new Set(['admin', 'local', 'config']);

  let totalStorage = 0;
  let totalCollections = 0;
  const details = [];

  for (const db of dbs.databases) {
    if (systemDbs.has(db.name)) continue;
    const dbConn = conn.useDb(db.name);
    const colls = await dbConn.db.listCollections().toArray();
    const stats = await dbConn.db.stats();
    totalStorage += stats.storageSize || 0;
    totalCollections += colls.length;
    details.push({
      db: db.name,
      collections: colls.length,
      sizeBytes: stats.storageSize || 0,
    });
  }

  return {
    cluster: index,
    databases: details.length,
    collections: totalCollections,
    storageBytes: totalStorage,
    storageMB: Math.round(totalStorage / 1024 / 1024),
    details,
  };
}

async function getClusterStatsAll(summaryOnly = false) {
  const results = [];
  for (let i = 1; i <= 10; i++) {
    try {
      const stats = await getClusterStats(i);
      if (summaryOnly) {
        results.push({
          cluster: stats.cluster,
          databases: stats.databases,
          collections: stats.collections,
          storageMB: stats.storageMB,
        });
      } else {
        results.push(stats);
      }
    } catch (e) {
      results.push({
        cluster: i,
        error: e.message,
        databases: 0,
        collections: 0,
        storageMB: 0,
      });
    }
  }
  return results;
}

async function pushToCluster(index, dbName, collectionName, payload) {
  const conn = await getClusterConnection(index);
  if (!conn) throw new Error(`Cluster ${index} not configured`);
  if (!dbName || !collectionName) throw new Error('dbName and collectionName are required');

  const coll = conn.useDb(dbName).collection(collectionName);
  const result = await coll.insertOne({ ...payload, _pushedAt: new Date() });
  return { ok: true, insertedId: result.insertedId };
}

module.exports = { getClusterStatsAll, pushToCluster, clusterUris };
