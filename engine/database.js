// ================================================================
// PORTMAN ENGINE — database.js
// Provisions PostgreSQL, MySQL, Redis
// Never passes passwords as CLI arguments — uses temp SQL files
// Tracks Redis DB index assignments in encrypted registry
// ================================================================

const { exec }  = require("child_process");
const fs        = require("fs");
const path      = require("path");
const os        = require("os");
const crypto    = require("crypto");
const reg       = require("./registry");

// ── Internal exec ─────────────────────────────────────────────
function run(cmd, opts = {}) {
  return new Promise((resolve, reject) => {
    exec(cmd, { maxBuffer: 1024 * 1024 * 10, ...opts }, (err, stdout, stderr) => {
      if (err) return reject(new Error(stderr?.trim() || err.message));
      resolve(stdout?.trim() || "");
    });
  });
}

// ── Write a secure temp SQL file ──────────────────────────────
// Passwords must never appear as shell arguments — visible in ps/history
function writeTempSQL(content) {
  const tmpPath = path.join(os.tmpdir(), `portman_${crypto.randomBytes(8).toString("hex")}.sql`);
  fs.writeFileSync(tmpPath, content, { mode: 0o600 });
  return tmpPath;
}

function deleteTempFile(filePath) {
  try { fs.unlinkSync(filePath); } catch {}
}

// ── Write a temp .pgpass file and copy into container ─────────
// Avoids PGPASSWORD in env/ps — uses PGPASSFILE instead
async function withPgPass(containerName, password, callback) {
  const hostTmp      = path.join(os.tmpdir(), `portman_pgpass_${crypto.randomBytes(8).toString("hex")}`);
  const containerTmp = `/tmp/.pgpass_${crypto.randomBytes(4).toString("hex")}`;
  // Format: hostname:port:database:username:password
  fs.writeFileSync(hostTmp, `*:*:*:postgres:${password}`, { mode: 0o600 });
  try {
    await run(`docker cp "${hostTmp}" ${containerName}:${containerTmp}`);
    await run(`docker exec ${containerName} chmod 600 ${containerTmp}`);
    return await callback(containerTmp);
  } finally {
    deleteTempFile(hostTmp);
    try { await run(`docker exec ${containerName} rm -f ${containerTmp}`); } catch {}
  }
}

// ── Write a temp .my.cnf and copy into container ──────────────
// Avoids MYSQL_PWD in env/ps — uses --defaults-file instead
async function withMyCnf(containerName, password, callback) {
  const hostTmp      = path.join(os.tmpdir(), `portman_mycnf_${crypto.randomBytes(8).toString("hex")}`);
  const containerTmp = `/tmp/.my_${crypto.randomBytes(4).toString("hex")}.cnf`;
  fs.writeFileSync(hostTmp, `[client]\npassword=${password}\n`, { mode: 0o600 });
  try {
    await run(`docker cp "${hostTmp}" ${containerName}:${containerTmp}`);
    await run(`docker exec ${containerName} chmod 600 ${containerTmp}`);
    return await callback(containerTmp);
  } finally {
    deleteTempFile(hostTmp);
    try { await run(`docker exec ${containerName} rm -f ${containerTmp}`); } catch {}
  }
}

// ── Sanitize identifiers (db name, username) ──────────────────
function sanitizeIdentifier(val) {
  // Only allow alphanumeric and underscores — no SQL injection possible
  if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(val)) {
    throw new Error(`Invalid identifier '${val}'. Use only letters, numbers, underscores. Must start with a letter or underscore.`);
  }
  return val;
}

// ── Get VPS IP for connection string output ───────────────────
function getVPSIP() {
  const config = reg.loadConfig();
  return config.vpsIp || "127.0.0.1";
}

// ── Get stored DB root password from encrypted registry ───────
function getRootPasswordFromRegistry(registry, type) {
  if (type === "mysql")    return registry?.mysqlRootPassword || null;
  if (type === "postgres") return registry?.pgRootPassword    || null;
  return null;
}

// ════════════════════════════════════════════════════════════
// POSTGRESQL
// ════════════════════════════════════════════════════════════

async function createPostgres({ dbName, dbUser, dbPassword, portmanPassword }) {
  const log = [];

  sanitizeIdentifier(dbName);
  sanitizeIdentifier(dbUser);

  // Load registry once — used for root password lookup and later registration
  let registry;
  try { registry = reg.loadRegistry(portmanPassword); } catch {}
  const pgRoot = getRootPasswordFromRegistry(registry, "postgres");

  log.push(`[pg] Creating database '${dbName}' and user '${dbUser}'...`);

  // Write SQL to temp file — never pass password as argument
  const sql = `
CREATE DATABASE ${dbName};
CREATE USER ${dbUser} WITH PASSWORD '${dbPassword.replace(/'/g, "''")}';
GRANT ALL PRIVILEGES ON DATABASE ${dbName} TO ${dbUser};
\\c ${dbName}
GRANT ALL ON SCHEMA public TO ${dbUser};
`.trim();

  const tmpPath = writeTempSQL(sql);

  try {
    // Copy SQL file into the container
    const containerTmp = `/tmp/portman_setup_${crypto.randomBytes(4).toString("hex")}.sql`;
    await run(`docker cp "${tmpPath}" docker-postgres-1:${containerTmp}`);
    deleteTempFile(tmpPath);

    // Execute inside container — use .pgpass file so password is never in env/ps
    if (pgRoot) {
      await withPgPass("docker-postgres-1", pgRoot, async (pgpassPath) => {
        await run(`docker exec -e PGPASSFILE=${pgpassPath} docker-postgres-1 psql -U postgres -f ${containerTmp}`);
      });
    } else {
      await run(`docker exec docker-postgres-1 psql -U postgres -f ${containerTmp}`);
    }
    await run(`docker exec docker-postgres-1 rm -f ${containerTmp}`);

    log.push(`[pg] ✓ Database and user created.`);
  } catch (e) {
    deleteTempFile(tmpPath);
    log.push(`[pg][error] ${e.message}`);
    return { success: false, log };
  }

  // Register in encrypted registry
  if (!registry) registry = reg.loadRegistry(portmanPassword);
  if (!registry.databases) registry.databases = [];
  registry.databases.push({
    type:        "postgres",
    dbName,
    dbUser,
    createdAt:   new Date().toISOString(),
  });
  reg.saveRegistry(registry, portmanPassword);
  reg.audit("DB_CREATE", { type: "postgres", dbName, dbUser });

  log.push(`[pg] Registered in portman registry.`);

  const pmURL     = `postgresql://${dbUser}:YOUR_PASSWORD@127.0.0.1:5432/${dbName}?sslmode=disable`;
  const dockerURL = `postgresql://${dbUser}:YOUR_PASSWORD@docker-postgres-1:5432/${dbName}?sslmode=disable`;

  return {
    success: true,
    log,
    connections: {
      label:    "PostgreSQL",
      pm2:      pmURL,
      docker:   dockerURL,
      note:     "Replace YOUR_PASSWORD with your actual password in your .env",
    },
  };
}

async function dropPostgres({ dbName, dbUser, portmanPassword }) {
  const log = [];
  sanitizeIdentifier(dbName);
  if (dbUser) sanitizeIdentifier(dbUser);

  const sql = [
    `DROP DATABASE IF EXISTS ${dbName};`,
    dbUser ? `DROP USER IF EXISTS ${dbUser};` : "",
  ].filter(Boolean).join("\n");

  const tmpPath = writeTempSQL(sql);

  try {
    const containerTmp = `/tmp/portman_drop_${crypto.randomBytes(4).toString("hex")}.sql`;
    await run(`docker cp "${tmpPath}" docker-postgres-1:${containerTmp}`);
    deleteTempFile(tmpPath);
    await run(`docker exec docker-postgres-1 psql -U postgres -f ${containerTmp}`);
    await run(`docker exec docker-postgres-1 rm -f ${containerTmp}`);
    log.push(`[pg] ✓ Dropped database '${dbName}'${dbUser ? ` and user '${dbUser}'` : ""}.`);
  } catch (e) {
    deleteTempFile(tmpPath);
    log.push(`[pg][error] ${e.message}`);
    return { success: false, log };
  }

  // Remove from registry
  const registry = reg.loadRegistry(portmanPassword);
  if (registry.databases) {
    registry.databases = registry.databases.filter((d) => d.dbName !== dbName);
    reg.saveRegistry(registry, portmanPassword);
  }
  reg.audit("DB_DROP", { type: "postgres", dbName });

  return { success: true, log };
}

// ════════════════════════════════════════════════════════════
// MYSQL
// ════════════════════════════════════════════════════════════

async function createMySQL({ dbName, dbUser, dbPassword, portmanPassword }) {
  const log = [];
  sanitizeIdentifier(dbName);
  sanitizeIdentifier(dbUser);
  if (dbPassword.includes('\0')) {
    throw new Error("Database password cannot contain null bytes.");
  }

  // Load registry once — used for root password lookup and later registration
  let registry;
  try { registry = reg.loadRegistry(portmanPassword); } catch {}
  const mysqlRoot = getRootPasswordFromRegistry(registry, "mysql");

  log.push(`[mysql] Creating database '${dbName}' and user '${dbUser}'...`);

  const sql = `
CREATE DATABASE IF NOT EXISTS \`${dbName}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '${dbUser}'@'%' IDENTIFIED BY '${dbPassword.replace(/'/g, "\\'")}';
GRANT ALL PRIVILEGES ON \`${dbName}\`.* TO '${dbUser}'@'%';
FLUSH PRIVILEGES;
`.trim();

  const tmpPath = writeTempSQL(sql);

  try {
    const containerTmp = `/tmp/portman_setup_${crypto.randomBytes(4).toString("hex")}.sql`;
    await run(`docker cp "${tmpPath}" docker-mysql-1:${containerTmp}`);
    deleteTempFile(tmpPath);
    // Use .my.cnf so password is never in env/ps
    if (mysqlRoot) {
      await withMyCnf("docker-mysql-1", mysqlRoot, async (cnfPath) => {
        await run(`docker exec docker-mysql-1 mysql --defaults-file=${cnfPath} -u root -e "source ${containerTmp}"`);
      });
    } else {
      // No stored root password — fetch from container env and use .my.cnf
      const containerRootPwd = await run(`docker exec docker-mysql-1 printenv MYSQL_ROOT_PASSWORD`).catch(() => "");
      if (containerRootPwd) {
        await withMyCnf("docker-mysql-1", containerRootPwd, async (cnfPath) => {
          await run(`docker exec docker-mysql-1 mysql --defaults-file=${cnfPath} -u root -e "source ${containerTmp}"`);
        });
      } else {
        await run(`docker exec docker-mysql-1 mysql -u root -e "source ${containerTmp}"`);
      }
    }
    await run(`docker exec docker-mysql-1 rm -f ${containerTmp}`);
    log.push(`[mysql] ✓ Database and user created.`);
  } catch (e) {
    deleteTempFile(tmpPath);
    log.push(`[mysql][error] ${e.message}`);
    return { success: false, log };
  }

  if (!registry) registry = reg.loadRegistry(portmanPassword);
  if (!registry.databases) registry.databases = [];
  registry.databases.push({
    type:      "mysql",
    dbName,
    dbUser,
    createdAt: new Date().toISOString(),
  });
  reg.saveRegistry(registry, portmanPassword);
  reg.audit("DB_CREATE", { type: "mysql", dbName, dbUser });

  log.push(`[mysql] Registered in portman registry.`);

  return {
    success: true,
    log,
    connections: {
      label:  "MySQL",
      pm2:    `mysql://${dbUser}:YOUR_PASSWORD@127.0.0.1:3306/${dbName}`,
      docker: `mysql://${dbUser}:YOUR_PASSWORD@docker-mysql-1:3306/${dbName}`,
      note:   "Replace YOUR_PASSWORD with your actual password in your .env",
    },
  };
}

async function dropMySQL({ dbName, dbUser, portmanPassword }) {
  const log = [];
  sanitizeIdentifier(dbName);
  if (dbUser) sanitizeIdentifier(dbUser);

  const sql = [
    `DROP DATABASE IF EXISTS \`${dbName}\`;`,
    dbUser ? `DROP USER IF EXISTS '${dbUser}'@'%'; FLUSH PRIVILEGES;` : "",
  ].filter(Boolean).join("\n");

  const tmpPath = writeTempSQL(sql);

  try {
    const containerTmp = `/tmp/portman_drop_${crypto.randomBytes(4).toString("hex")}.sql`;
    await run(`docker cp "${tmpPath}" docker-mysql-1:${containerTmp}`);
    deleteTempFile(tmpPath);
    // No stored password for drop — read from container env (acceptable for drop ops)
    const dropPwd = await run(`docker exec docker-mysql-1 printenv MYSQL_ROOT_PASSWORD`).catch(() => "");
    if (dropPwd) {
      await withMyCnf("docker-mysql-1", dropPwd, async (cnfPath) => {
        await run(`docker exec docker-mysql-1 mysql --defaults-file=${cnfPath} -u root -e "source ${containerTmp}"`);
      });
    } else {
      await run(`docker exec docker-mysql-1 mysql -u root -e "source ${containerTmp}"`);
    }
    await run(`docker exec docker-mysql-1 rm -f ${containerTmp}`);
    log.push(`[mysql] ✓ Dropped.`);
  } catch (e) {
    deleteTempFile(tmpPath);
    return { success: false, log: [...log, `[mysql][error] ${e.message}`] };
  }

  const registry = reg.loadRegistry(portmanPassword);
  if (registry.databases) {
    registry.databases = registry.databases.filter((d) => d.dbName !== dbName);
    reg.saveRegistry(registry, portmanPassword);
  }
  reg.audit("DB_DROP", { type: "mysql", dbName });

  return { success: true, log };
}

// ════════════════════════════════════════════════════════════
// REDIS
// ════════════════════════════════════════════════════════════

const REDIS_MAX_DBS = 16; // Redis default: 0-15

async function getRedisUsedIndices() {
  // INFO keyspace shows only DBs that have keys
  try {
    const raw = await run(`docker exec docker-redis-1 redis-cli INFO keyspace`);
    const used = new Set();
    for (const line of raw.split("\n")) {
      const m = line.match(/^db(\d+):/);
      if (m) used.add(parseInt(m[1]));
    }
    return used;
  } catch {
    return new Set();
  }
}

function getRedisAssignedIndices(registry) {
  // Source of truth for assignments — registry wins over INFO keyspace
  // (an empty assigned DB doesn't show in INFO keyspace)
  const assigned = new Set();
  if (registry.redisDbs) {
    for (const entry of registry.redisDbs) {
      if (entry.status !== "free") assigned.add(entry.dbIndex);
    }
  }
  return assigned;
}

async function createRedis({ appName, portmanPassword }) {
  const log = [];

  const registry = reg.loadRegistry(portmanPassword);
  if (!registry.redisDbs) registry.redisDbs = [];

  const assigned = getRedisAssignedIndices(registry);
  log.push(`[redis] Assigned indices: ${assigned.size > 0 ? [...assigned].join(", ") : "none"}`);

  // Find next free index
  let freeIndex = null;
  for (let i = 0; i < REDIS_MAX_DBS; i++) {
    if (!assigned.has(i)) { freeIndex = i; break; }
  }

  if (freeIndex === null) {
    return { success: false, log: [...log, `[redis][error] All 16 Redis databases (0-15) are assigned.`] };
  }

  log.push(`[redis] Assigning DB index ${freeIndex} to '${appName}'`);

  // Flush the index first — clean slate
  try {
    await run(`docker exec docker-redis-1 redis-cli -n ${freeIndex} FLUSHDB`);
    log.push(`[redis] ✓ Flushed DB ${freeIndex} (clean start)`);
  } catch (e) {
    log.push(`[redis][warn] Could not flush DB ${freeIndex}: ${e.message}`);
  }

  // Register in encrypted registry
  registry.redisDbs.push({
    appName,
    dbIndex:    freeIndex,
    status:     "active",
    assignedAt: new Date().toISOString(),
  });
  reg.saveRegistry(registry, portmanPassword);
  reg.audit("REDIS_ASSIGN", { appName, dbIndex: freeIndex });

  log.push(`[redis] Registered DB ${freeIndex} → '${appName}' in registry.`);

  return {
    success: true,
    log,
    connections: {
      label:  "Redis",
      pm2:    `redis://127.0.0.1:6379/${freeIndex}`,
      docker: `redis://docker-redis-1:6379/${freeIndex}`,
      dbIndex: freeIndex,
    },
  };
}

async function freeRedis({ appName, portmanPassword }) {
  const log = [];
  const registry = reg.loadRegistry(portmanPassword);

  if (!registry.redisDbs) return { success: false, log: ["[redis] No Redis assignments found."] };

  const entry = registry.redisDbs.find((r) => r.appName === appName && r.status === "active");
  if (!entry) return { success: false, log: [`[redis] No active Redis DB found for '${appName}'.`] };

  // Flush before freeing
  try {
    await run(`docker exec docker-redis-1 redis-cli -n ${entry.dbIndex} FLUSHDB`);
    log.push(`[redis] ✓ Flushed DB ${entry.dbIndex}`);
  } catch (e) {
    log.push(`[redis][warn] Flush failed: ${e.message}`);
  }

  entry.status    = "free";
  entry.freedAt   = new Date().toISOString();
  reg.saveRegistry(registry, portmanPassword);
  reg.audit("REDIS_FREE", { appName, dbIndex: entry.dbIndex });

  log.push(`[redis] DB ${entry.dbIndex} freed and available for reassignment.`);
  return { success: true, log };
}

// ── List all DB registrations ─────────────────────────────────
function listDatabases(portmanPassword) {
  const registry = reg.loadRegistry(portmanPassword);
  return {
    postgres: (registry.databases || []).filter((d) => d.type === "postgres"),
    mysql:    (registry.databases || []).filter((d) => d.type === "mysql"),
    redis:    (registry.redisDbs  || []),
  };
}

module.exports = {
  createPostgres, dropPostgres,
  createMySQL,    dropMySQL,
  createRedis,    freeRedis,
  listDatabases,
  getRedisAssignedIndices,
  getRedisUsedIndices,
  getRootPasswordFromRegistry,
};
