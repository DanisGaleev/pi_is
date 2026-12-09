const TOKEN_KEY = 'pi_is_token';

export function getToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token) {
  localStorage.setItem(TOKEN_KEY, token);
}

export function clearToken() {
  localStorage.removeItem(TOKEN_KEY);
}

function toQuery(params = {}) {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') {
      sp.set(k, String(v));
    }
  }
  const qs = sp.toString();
  return qs ? `?${qs}` : '';
}

async function request(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  const token = getToken();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  let body = options.body;
  if (body instanceof FormData) {
    // let the browser set the multipart boundary itself
  } else if (body !== undefined && typeof body !== 'string') {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(body);
  }

  const res = await fetch(path, { ...options, headers, body });
  const text = await res.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }

  if (!res.ok) {
    const detail = data && typeof data === 'object' ? data.detail || data.message : null;
    const err = new Error(detail || `Ошибка HTTP ${res.status}`);
    err.status = res.status;
    err.data = data;
    throw err;
  }

  return data;
}

export function login(username, password) {
  return request('/api/auth/login', {
    method: 'POST',
    body: { username, password },
  });
}

export function getMe() {
  return request('/api/auth/me');
}

export function listIncidents(params = {}) {
  return request(`/api/incidents${toQuery(params)}`);
}

export function createIncident(data) {
  return request('/api/incidents', {
    method: 'POST',
    body: data,
  });
}

export function getIncident(id) {
  return request(`/api/incidents/${id}`);
}

export function updateIncident(id, data) {
  return request(`/api/incidents/${id}`, {
    method: 'PATCH',
    body: data,
  });
}

export function changeIncidentStatus(id, status, outcome) {
  const payload = outcome !== undefined ? { status, outcome } : { status };
  return request(`/api/incidents/${id}/status`, {
    method: 'POST',
    body: payload,
  });
}

export function sendSignal(data) {
  return request('/api/signals', {
    method: 'POST',
    body: data,
  });
}

export function listInstructions() {
  return request('/api/instructions');
}

export function updateStep(incidentId, stepIndex, completed) {
  return request(`/api/incidents/${incidentId}/steps/${stepIndex}`, {
    method: 'PUT',
    body: { completed },
  });
}

export function listUsers(params = {}) {
  return request(`/api/users${toQuery(params)}`);
}

export function createTask(incidentId, data) {
  return request(`/api/incidents/${incidentId}/tasks`, {
    method: 'POST',
    body: data,
  });
}

export function listTasks(params = {}) {
  return request(`/api/tasks${toQuery(params)}`);
}

export function updateTask(taskId, data) {
  return request(`/api/tasks/${taskId}`, {
    method: 'PATCH',
    body: data,
  });
}

export function getRkn(incidentId) {
  return request(`/api/incidents/${incidentId}/rkn`);
}

export function updateRkn(incidentId, rknDraft) {
  return request(`/api/incidents/${incidentId}/rkn`, {
    method: 'PUT',
    body: { rkn_draft: rknDraft },
  });
}

export function confirmRkn(incidentId, confirmation) {
  return request(`/api/incidents/${incidentId}/rkn/confirm`, {
    method: 'POST',
    body: { confirmation: confirmation || '' },
  });
}

export function getDispatchRules() {
  return request('/api/incidents/dispatch-rules');
}

export function checkEscalations() {
  return request('/api/escalations/check', {
    method: 'POST',
  });
}

export function listNotifications(params = {}) {
  return request(`/api/notifications${toQuery(params)}`);
}

export function getMonthlyReport(year, month) {
  return request(`/api/reports/monthly${toQuery({ year, month })}`);
}

export function getByTypeReport(year, month) {
  return request(`/api/reports/by-type${toQuery({ year, month })}`);
}

// --- Вложения ---

export function listIncidentAttachments(incidentId, taskId) {
  return request(`/api/incidents/${incidentId}/attachments${toQuery({ task_id: taskId })}`);
}

export function uploadIncidentAttachment(incidentId, file, taskId) {
  const form = new FormData();
  form.append('file', file);
  if (taskId) form.append('task_id', String(taskId));
  return request(`/api/incidents/${incidentId}/attachments`, {
    method: 'POST',
    body: form,
  });
}

export function listTaskAttachments(taskId) {
  return request(`/api/tasks/${taskId}/attachments`);
}

export function uploadTaskAttachment(taskId, file) {
  const form = new FormData();
  form.append('file', file);
  return request(`/api/tasks/${taskId}/attachments`, {
    method: 'POST',
    body: form,
  });
}

export function attachExistingFileToTask(taskId, attachmentId) {
  return request(`/api/tasks/${taskId}/attachments/${attachmentId}`, {
    method: 'POST',
  });
}

export function detachTaskAttachment(taskId, attachmentId, deleteFile = false) {
  return request(
    `/api/tasks/${taskId}/attachments/${attachmentId}${toQuery({ delete_file: deleteFile })}`,
    { method: 'DELETE' }
  );
}

export function deleteAttachment(attachmentId) {
  return request(`/api/attachments/${attachmentId}`, { method: 'DELETE' });
}

export function attachmentDownloadUrl(attachmentId) {
  return `/api/attachments/${attachmentId}/download`;
}

export async function downloadAttachment(attachmentId, filename = 'attachment') {
  const headers = {};
  const token = getToken();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  const res = await fetch(attachmentDownloadUrl(attachmentId), { headers });
  if (!res.ok) {
    let detail = '';
    try {
      const data = await res.json();
      detail = data?.detail || data?.message || '';
    } catch {
      detail = '';
    }
    throw new Error(detail || `Ошибка скачивания (${res.status})`);
  }
  const blob = await res.blob();
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = objectUrl;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}

// --- Мульти-исполнители задач ---

export function setTaskAssignees(taskId, assigneeIds) {
  return request(`/api/tasks/${taskId}/assignees`, {
    method: 'PUT',
    body: { assignee_ids: assigneeIds },
  });
}

export function addTaskAssignee(taskId, userId) {
  return request(`/api/tasks/${taskId}/assignees`, {
    method: 'POST',
    body: { user_id: userId },
  });
}

export function removeTaskAssignee(taskId, userId) {
  return request(`/api/tasks/${taskId}/assignees/${userId}`, { method: 'DELETE' });
}

// --- Telegram-уведомления ---

export function getTelegramConfig() {
  return request('/api/telegram/config');
}

export function updateTelegramConfig(data) {
  return request('/api/telegram/config', { method: 'PUT', body: data });
}

export function verifyTelegramConnection() {
  return request('/api/telegram/verify', { method: 'POST' });
}

export function discoverTelegramChats(offset) {
  return request(`/api/telegram/discover${toQuery({ offset })}`);
}

export function listTelegramSubscriptions() {
  return request('/api/telegram/subscriptions');
}

export function createTelegramSubscription(data) {
  return request('/api/telegram/subscriptions', { method: 'POST', body: data });
}

export function updateTelegramSubscription(subId, data) {
  return request(`/api/telegram/subscriptions/${subId}`, { method: 'PATCH', body: data });
}

export function deleteTelegramSubscription(subId) {
  return request(`/api/telegram/subscriptions/${subId}`, { method: 'DELETE' });
}

export function sendTelegramTest(chatId, message) {
  return request('/api/telegram/test', { method: 'POST', body: { chat_id: chatId, message } });
}

export function pollTelegramUpdates(offset) {
  return request(`/api/telegram/poll${toQuery({ offset })}`, { method: 'POST' });
}
