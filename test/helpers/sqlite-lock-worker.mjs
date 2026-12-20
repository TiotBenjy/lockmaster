import { parentPort, workerData } from 'node:worker_threads';
import Database from 'better-sqlite3';

// Fil séparé qui tient un verrou exclusif sur une base SQLite pendant `holdMs` (voir sqlite-files.ts).

const db = new Database(workerData.path);
db.exec('BEGIN EXCLUSIVE');
parentPort.postMessage('locked');
setTimeout(() => {
  db.exec('COMMIT');
  db.close();
}, workerData.holdMs);
