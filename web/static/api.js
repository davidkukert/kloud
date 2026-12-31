const MULTIPART_THRESHOLD = 5 * 1024 * 1024; // 5 MiB
const CHUNK_SIZE = 5 * 1024 * 1024;

let activeOrgId = '';

export function setActiveOrgId(id) {
  activeOrgId = id || '';
}

export function getActiveOrgId() {
  return activeOrgId;
}

export async function apiRequest(path, options = {}) {
  const headers = { 'X-Kloud-Request': '1', ...(options.headers || {}) };
  if (activeOrgId && !headers['X-Kloud-Org']) {
    headers['X-Kloud-Org'] = activeOrgId;
  }
  let body = options.body;
  if (body && !(body instanceof FormData) && !(body instanceof Blob) && typeof body === 'object') {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(body);
  }
  const resp = await fetch(path, {
    credentials: 'same-origin',
    ...options,
    headers,
    body,
  });
  const contentType = resp.headers.get('Content-Type') || '';
  const data = contentType.includes('application/json') ? await resp.json() : await resp.text();
  if (!resp.ok) {
    const msg = (data && data.error) || `Erro HTTP ${resp.status}`;
    const err = new Error(msg);
    err.status = resp.status;
    err.data = data;
    throw err;
  }
  return data;
}

export function uploadFileWithProgress(bucket, key, file, onProgress) {
  if (file.size >= MULTIPART_THRESHOLD) {
    return uploadMultipart(bucket, key, file, onProgress);
  }
  return new Promise((resolve, reject) => {
    const form = new FormData();
    form.append('key', key);
    form.append('file', file, file.name);
    if (file.type) {
      form.append('content_type', file.type);
    }

    const xhr = new XMLHttpRequest();
    xhr.open('POST', `/api/v1/buckets/${encodeURIComponent(bucket)}/objects/upload`);
    xhr.withCredentials = true;
    xhr.setRequestHeader('X-Kloud-Request', '1');
    if (activeOrgId) {
      xhr.setRequestHeader('X-Kloud-Org', activeOrgId);
    }
    xhr.upload.onprogress = (ev) => {
      if (ev.lengthComputable && onProgress) {
        onProgress(Math.round((ev.loaded / ev.total) * 100));
      }
    };
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        if (onProgress) onProgress(100);
        try {
          resolve(JSON.parse(xhr.responseText));
        } catch {
          resolve({});
        }
      } else {
        let msg = `Erro HTTP ${xhr.status}`;
        try {
          const parsed = JSON.parse(xhr.responseText);
          if (parsed.error) msg = parsed.error;
        } catch {}
        reject(new Error(msg));
      }
    };
    xhr.onerror = () => reject(new Error('Falha de rede durante o upload'));
    xhr.send(form);
  });
}

async function uploadMultipart(bucket, key, file, onProgress) {
  const init = await apiRequest(`/api/v1/buckets/${encodeURIComponent(bucket)}/multipart/init`, {
    method: 'POST',
    body: { key, content_type: file.type || 'application/octet-stream' },
  });
  const uploadId = init.upload_id;
  const totalParts = Math.ceil(file.size / CHUNK_SIZE);
  const parts = [];
  let uploadedBytes = 0;

  try {
    for (let i = 0; i < totalParts; i++) {
      const start = i * CHUNK_SIZE;
      const end = Math.min(start + CHUNK_SIZE, file.size);
      const chunk = file.slice(start, end);
      const partNumber = i + 1;

      const partRes = await apiRequest(
        `/api/v1/buckets/${encodeURIComponent(bucket)}/multipart/${encodeURIComponent(uploadId)}/parts/${partNumber}?key=${encodeURIComponent(key)}`,
        { method: 'PUT', body: chunk }
      );
      parts.push({ part_number: partRes.part_number, etag: partRes.etag });
      uploadedBytes += chunk.size;
      if (onProgress) {
        onProgress(Math.min(99, Math.round((uploadedBytes / file.size) * 100)));
      }
    }

    const done = await apiRequest(
      `/api/v1/buckets/${encodeURIComponent(bucket)}/multipart/${encodeURIComponent(uploadId)}/complete`,
      { method: 'POST', body: { key, parts } }
    );
    if (onProgress) onProgress(100);
    return done;
  } catch (err) {
    try {
      await apiRequest(
        `/api/v1/buckets/${encodeURIComponent(bucket)}/multipart/${encodeURIComponent(uploadId)}?key=${encodeURIComponent(key)}`,
        { method: 'DELETE' }
      );
    } catch {}
    throw err;
  }
}
