/* IndexedDB storage shared by the background page and extension pages. */
(function (root) {
  "use strict";

  const DB_NAME = "js-collector-db";
  const DB_VERSION = 1;
  let openPromise = null;

  function open() {
    if (openPromise) return openPromise;
    openPromise = new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, DB_VERSION);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains("sessions")) {
          const sessions = db.createObjectStore("sessions", { keyPath: "id" });
          sessions.createIndex("createdAt", "createdAt", { unique: false });
          sessions.createIndex("tabId", "tabId", { unique: false });
        }
        if (!db.objectStoreNames.contains("captures")) {
          const captures = db.createObjectStore("captures", { keyPath: "id" });
          captures.createIndex("sessionId", "sessionId", { unique: false });
          captures.createIndex("capturedAt", "capturedAt", { unique: false });
          captures.createIndex("sha256", "sha256", { unique: false });
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => {
        openPromise = null;
        reject(request.error || new Error("Could not open the local database."));
      };
      request.onblocked = () => reject(new Error("Database upgrade is blocked by another extension page. Close old JS Collector tabs and retry."));
    });
    return openPromise;
  }

  function requestResult(request) {
    return new Promise((resolve, reject) => {
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error || new Error("IndexedDB request failed."));
    });
  }

  async function put(storeName, value) {
    const db = await open();
    const tx = db.transaction(storeName, "readwrite");
    const result = requestResult(tx.objectStore(storeName).put(value));
    await new Promise((resolve, reject) => {
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error || new Error("Database transaction failed."));
      tx.onabort = () => reject(tx.error || new Error("Database transaction aborted."));
    });
    return result;
  }

  async function get(storeName, key) {
    const db = await open();
    const tx = db.transaction(storeName, "readonly");
    return requestResult(tx.objectStore(storeName).get(key));
  }

  async function getAll(storeName) {
    const db = await open();
    const tx = db.transaction(storeName, "readonly");
    return requestResult(tx.objectStore(storeName).getAll());
  }

  async function getByIndex(storeName, indexName, key) {
    const db = await open();
    const tx = db.transaction(storeName, "readonly");
    return requestResult(tx.objectStore(storeName).index(indexName).getAll(key));
  }

  async function deleteOne(storeName, key) {
    const db = await open();
    const tx = db.transaction(storeName, "readwrite");
    tx.objectStore(storeName).delete(key);
    await new Promise((resolve, reject) => {
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error || new Error("Database delete failed."));
      tx.onabort = () => reject(tx.error || new Error("Database delete aborted."));
    });
  }

  async function deleteSession(sessionId) {
    const db = await open();
    const tx = db.transaction(["sessions", "captures"], "readwrite");
    tx.objectStore("sessions").delete(sessionId);
    const captureStore = tx.objectStore("captures");
    const index = captureStore.index("sessionId");
    const cursorRequest = index.openCursor(IDBKeyRange.only(sessionId));
    cursorRequest.onsuccess = () => {
      const cursor = cursorRequest.result;
      if (cursor) {
        cursor.delete();
        cursor.continue();
      }
    };
    await new Promise((resolve, reject) => {
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error || new Error("Session deletion failed."));
      tx.onabort = () => reject(tx.error || new Error("Session deletion aborted."));
    });
  }

  async function clearAll() {
    const db = await open();
    const tx = db.transaction(["sessions", "captures"], "readwrite");
    tx.objectStore("sessions").clear();
    tx.objectStore("captures").clear();
    await new Promise((resolve, reject) => {
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error || new Error("Database clear failed."));
      tx.onabort = () => reject(tx.error || new Error("Database clear aborted."));
    });
  }

  root.JSCDb = {
    open,
    putSession: (value) => put("sessions", value),
    putCapture: (value) => put("captures", value),
    getSession: (id) => get("sessions", id),
    getSessions: () => getAll("sessions"),
    getCaptures: (sessionId) => getByIndex("captures", "sessionId", sessionId),
    deleteSession,
    clearAll
  };
})(typeof self !== "undefined" ? self : window);
