// Multi-cluster MongoDB connection manager for metafixerhud-payments
//
// Configure MONGODB_URI as a comma-separated list of connection strings:
//   mongodb+srv://user1:pass1@cluster1.mongodb.net,mongodb+srv://user2:pass2@cluster2.mongodb.net,...
//
// index 0 = cluster 1, index 1 = cluster 2, ... index 7 = cluster 8
//
// If MONGODB_URI contains only one URI, that single cluster is used.

const mongoose = require('mongoose');

// Parse comma- or space-separated URIs from MONGODB_URI, plus any CLUSTER3..CLUSTER10 / MONGODB_URI_1..10 env vars
const envClusterKeys = [
  'CLUSTER3', 'CLUSTER4', 'CLUSTER5', 'CLUSTER6', 'CLUSTER7', 'CLUSTER8', 'CLUSTER9', 'CLUSTER10',
  'MONGODB_URI_1', 'MONGODB_URI_2', 'MONGODB_URI_3', 'MONGODB_URI_4', 'MONGODB_URI_5', 'MONGODB_URI_6'
];
const rawUris = [
  ...(process.env.MONGODB_URI || '').split(/[\s,]+/),
  ...envClusterKeys.map((k) => process.env[k] || '')
];
const clusterUris = Array.from(new Set(rawUris.map((s) => s.trim()).filter(Boolean)));

const connections = new Map();
let fallbackIndex = 0;

/**
 * Get a Mongoose connection for a specific cluster index (0-based).
 * Reuses existing connection if already open; otherwise creates a new one.
 */
async function getClusterConnection(index) {
  if (index < 0 || index >= clusterUris.length) return null;

  if (connections.has(index)) {
    const conn = connections.get(index);
    if (conn.readyState === 1) return conn;
    try {
      await conn.close();
    } catch (e) {}
    connections.delete(index);
  }

  try {
    const conn = await mongoose.createConnection(clusterUris[index], {
      serverSelectionTimeoutMS: 8000,
      autoIndex: true,
    }).asPromise();
    connections.set(index, conn);
    return conn;
  } catch (err) {
    console.error(`[MongoDB] Cluster ${index + 1} connection failed: ${err.message}`);
    return null;
  }
}

/**
 * Initialize all clusters (optional; lazy on first use otherwise).
 */
async function initClusters() {
  const initPromises = clusterUris.map(async (uri, i) => {
    try {
      if (connections.has(i) && connections.get(i).readyState === 1) return;
      await mongoose.createConnection(uri, { serverSelectionTimeoutMS: 8000 }).asPromise();
      console.log(`[MongoDB] Connected to cluster ${i + 1}`);
    } catch (e) {
      console.warn(`[MongoDB] Cluster ${i + 1} not connected: ${e.message}`);
    }
  });
  await Promise.all(initPromises);
}

/**
 * Get a working cluster connection, falling back to the next available cluster
 * if the preferred one is down.
 */
async function getWorkingConnection(preferredIndex = 0) {
  const candidates = [preferredIndex, fallbackIndex];
  for (let i = 0; i < clusterUris.length; i++) {
    const idx = i === 0 ? preferredIndex : i;
    const conn = await getClusterConnection(idx);
    if (conn) {
      if (idx !== preferredIndex) fallbackIndex = idx;
      return conn;
    }
  }
  return null;
}

/**
 * Execute a MongoDB operation on a working cluster connection.
 * The `operation` receives the connection and returns a Promise.
 */
async function withCluster(preferredIndex, operation) {
  const conn = await getWorkingConnection(preferredIndex);
  if (!conn) throw new Error('No MongoDB cluster available');
  return operation(conn);
}

/**
 * List storage stats across all clusters.
 */
async function listAllClusterStats() {
  const results = [];
  for (let i = 0; i < clusterUris.length; i++) {
    try {
      const conn = await getClusterConnection(i);
      if (!conn) {
        results.push({ cluster: i + 1, error: 'Connection failed', databases: 0, collections: 0, storageMB: 0 });
        continue;
      }
      const admin = conn.db.admin();
      const dbs = await admin.listDatabases();
      const systemDbs = new Set(['admin', 'local', 'config']);
      let totalStorage = 0;
      let totalCollections = 0;
      for (const db of dbs.databases) {
        if (systemDbs.has(db.name)) continue;
        const dbConn = conn.useDb(db.name);
        const colls = await dbConn.db.listCollections().toArray();
        const stats = await dbConn.db.stats();
        totalStorage += stats.storageSize || 0;
        totalCollections += colls.length;
      }
      results.push({
        cluster: i + 1,
        databases: dbs.databases.filter((d) => !systemDbs.has(d.name)).length,
        collections: totalCollections,
        storageMB: Math.round(totalStorage / 1024 / 1024),
      });
    } catch (e) {
      results.push({ cluster: i + 1, error: e.message, databases: 0, collections: 0, storageMB: 0 });
    }
  }
  return results;
}

/**
 * Push data to a specific cluster by index (1-based).
 */
async function pushToCluster(clusterIndex, dbName, collectionName, payload) {
  const conn = await getClusterConnection(clusterIndex - 1);
  if (!conn) throw new Error(`Cluster ${clusterIndex} not available`);
  if (!dbName || !collectionName) throw new Error('dbName and collectionName are required');
  const coll = conn.useDb(dbName).collection(collectionName);
  const result = await coll.insertOne({ ...payload, _pushedAt: new Date() });
  return { ok: true, insertedId: result.insertedId };
}

module.exports = {
  initClusters,
  getWorkingConnection,
  withCluster,
  listAllClusterStats,
  pushToCluster,
  clusterUris,
};
