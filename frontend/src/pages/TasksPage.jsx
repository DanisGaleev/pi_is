import { useEffect, useState } from 'react';
import {
  addTaskAssignee,
  detachTaskAttachment,
  downloadAttachment,
  listTasks,
  listUsers,
  removeTaskAssignee,
  updateTask,
  uploadTaskAttachment,
} from '../api';

const DONE_STATUSES = new Set(['выполнена', 'завершена', 'закрыта', 'done']);
const MAX_TASK_ASSIGNEES = 3;
const ACCEPTED_FILE_TYPES =
  '.png,.jpg,.jpeg,.gif,.webp,.bmp,.txt,.log,.md,.json,.xml,.yaml,.yml,.ini,.conf,.csv,.tsv,.xlsx,.xls,.ods';

function isDone(status) {
  return DONE_STATUSES.has(String(status || '').trim().toLowerCase());
}

function formatSize(bytes) {
  if (!bytes && bytes !== 0) return '';
  if (bytes < 1024) return `${bytes} Б`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} КБ`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} МБ`;
}

export default function TasksPage({ user, onOpenIncident }) {
  const [scope, setScope] = useState('me');
  const [tasks, setTasks] = useState([]);
  const [results, setResults] = useState({});
  const [assignableUsers, setAssignableUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [savingId, setSavingId] = useState(null);
  const [reassigningId, setReassigningId] = useState(null);
  const [fileBusyId, setFileBusyId] = useState(null);
  const [error, setError] = useState('');
  const canEditOperational = ['ib_specialist', 'sysadmin', 'it_head'].includes(user?.role);

  async function loadTasks(currentScope = scope) {
    setLoading(true);
    setError('');
    try {
      const params = currentScope === 'me' ? { assigned_to: 'me' } : {};
      const [data, usersData] = await Promise.all([
        listTasks(params),
        canEditOperational ? listUsers({ assignable: true }) : Promise.resolve([]),
      ]);
      setTasks(data);
      setAssignableUsers(usersData);
      const initialResults = {};
      for (const t of data) {
        initialResults[t.id] = t.result || '';
      }
      setResults(initialResults);
    } catch (err) {
      setError(err.message || 'Не удалось загрузить задачи');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadTasks(scope);
  }, [scope]);

  async function handleComplete(task) {
    const resultText = (results[task.id] || '').trim();
    if (!resultText) {
      setError('Укажите результат выполнения задачи перед завершением');
      return;
    }
    setSavingId(task.id);
    setError('');
    try {
      await updateTask(task.id, {
        status: 'Выполнена',
        result: resultText,
      });
      await loadTasks(scope);
    } catch (err) {
      setError(err.message || 'Не удалось завершить задачу');
    } finally {
      setSavingId(null);
    }
  }

  async function handleAddAssignee(task, newAssigneeId) {
    if (!newAssigneeId) return;
    setReassigningId(task.id);
    setError('');
    try {
      await addTaskAssignee(task.id, Number(newAssigneeId));
      await loadTasks(scope);
    } catch (err) {
      setError(err.message || 'Не удалось добавить исполнителя');
    } finally {
      setReassigningId(null);
    }
  }

  async function handleRemoveAssignee(task, userId) {
    setReassigningId(task.id);
    setError('');
    try {
      await removeTaskAssignee(task.id, userId);
      await loadTasks(scope);
    } catch (err) {
      setError(err.message || 'Не удалось снять исполнителя');
    } finally {
      setReassigningId(null);
    }
  }

  async function handleUploadFile(task, e) {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setFileBusyId(task.id);
    setError('');
    try {
      await uploadTaskAttachment(task.id, file);
      await loadTasks(scope);
    } catch (err) {
      setError(err.message || 'Не удалось загрузить файл');
    } finally {
      setFileBusyId(null);
    }
  }

  async function handleDetachFile(task, attachmentId) {
    setFileBusyId(task.id);
    setError('');
    try {
      await detachTaskAttachment(task.id, attachmentId, false);
      await loadTasks(scope);
    } catch (err) {
      setError(err.message || 'Не удалось открепить файл');
    } finally {
      setFileBusyId(null);
    }
  }

  async function handleDownloadFile(attachment) {
    setError('');
    try {
      await downloadAttachment(attachment.id, attachment.filename);
    } catch (err) {
      setError(err.message || 'Не удалось скачать файл');
    }
  }

  return (
    <div>
      <div className="page-header">
        <h1>Мои задачи</h1>
        <div className="toolbar" style={{ marginBottom: 0 }}>
          <button
            type="button"
            className={`btn ${scope === 'me' ? 'btn-primary' : ''}`}
            onClick={() => setScope('me')}
          >
            Мои
          </button>
          <button
            type="button"
            className={`btn ${scope === 'all' ? 'btn-primary' : ''}`}
            onClick={() => setScope('all')}
          >
            Все
          </button>
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="card">
        {loading ? (
          <div className="muted">Загрузка задач...</div>
        ) : tasks.length === 0 ? (
          <div className="muted">Задач нет.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Инцидент</th>
                  <th>Задача</th>
                  <th>Исполнители</th>
                  <th>Файлы</th>
                  <th>Статус</th>
                  <th>Результат выполнения</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                {tasks.map((task) => {
                  const done = isDone(task.status);
                  return (
                    <tr key={task.id}>
                      <td className="mono">#{task.id}</td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-sm task-incident-btn"
                          title={`#${task.incident_id} ${task.incident_title || 'Открыть'}`}
                          onClick={() => onOpenIncident && onOpenIncident(task.incident_id)}
                        >
                          <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            #{task.incident_id} {task.incident_title || 'Открыть'}
                          </span>
                        </button>
                      </td>
                      <td className="col-task-title">
                        <div style={{ fontWeight: 600 }}>{task.title}</div>
                        {task.description && <div className="muted">{task.description}</div>}
                        {task.due_date && (
                          <div className="muted">
                            Срок:{' '}
                            {new Date(task.due_date).toLocaleString('ru-RU', {
                              year: 'numeric',
                              month: '2-digit',
                              day: '2-digit',
                              hour: '2-digit',
                              minute: '2-digit',
                            })}
                          </div>
                        )}
                      </td>
                      <td className="col-task-assignees">
                        <div className="assignee-badges" style={{ marginTop: 0, marginBottom: '6px' }}>
                          {(task.assignees && task.assignees.length > 0
                            ? task.assignees
                            : task.assigned_to_user
                            ? [task.assigned_to_user]
                            : []
                          ).map((a) => (
                            <span key={a.id} className="badge status-progress badge-assignee">
                              {a.label}
                              {canEditOperational && !done && (
                                <button
                                  type="button"
                                  className="badge-remove"
                                  disabled={reassigningId === task.id}
                                  onClick={() => handleRemoveAssignee(task, a.id)}
                                  title="Снять исполнителя"
                                >
                                  ×
                                </button>
                              )}
                            </span>
                          ))}
                        </div>
                        {canEditOperational && !done && (task.assignees?.length || 0) < MAX_TASK_ASSIGNEES && (
                          <select
                            className="select-compact"
                            value=""
                            onChange={(e) => handleAddAssignee(task, e.target.value)}
                            disabled={reassigningId === task.id}
                          >
                            <option value="">+ исполнитель</option>
                            {assignableUsers
                              .filter((u) => !(task.assignees || []).some((a) => a.id === u.id))
                              .map((u) => (
                                <option key={u.id} value={u.id}>
                                  {u.label}
                                </option>
                              ))}
                          </select>
                        )}
                      </td>
                      <td className="col-task-files">
                        {(task.attachments || []).map((a) => (
                          <div key={a.id} className="attachment-inline">
                            <button
                              type="button"
                              className="link-btn"
                              onClick={() => handleDownloadFile(a)}
                            >
                              📎 {a.filename}
                            </button>
                            <span className="muted">({formatSize(a.size_bytes)})</span>
                            {canEditOperational && !done && (
                              <button
                                type="button"
                                className="badge-remove"
                                disabled={fileBusyId === task.id}
                                onClick={() => handleDetachFile(task, a.id)}
                                title="Открепить файл от задачи"
                              >
                                ×
                              </button>
                            )}
                          </div>
                        ))}
                        {canEditOperational && !done && (
                          <label className="btn btn-sm btn-file" style={{ marginTop: '4px' }}>
                            {fileBusyId === task.id ? 'Загрузка...' : '+ файл'}
                            <input
                              type="file"
                              accept={ACCEPTED_FILE_TYPES}
                              style={{ display: 'none' }}
                              disabled={fileBusyId === task.id}
                              onChange={(e) => handleUploadFile(task, e)}
                            />
                          </label>
                        )}
                      </td>
                      <td>
                        <span className={`badge ${done ? 'status-closed' : 'status-progress'}`}>
                          {task.status}
                        </span>
                      </td>
                      <td className="col-task-result">
                        {canEditOperational ? (
                          <input
                            type="text"
                            value={results[task.id] ?? ''}
                            title={results[task.id] ?? ''}
                            onChange={(e) =>
                              setResults((prev) => ({ ...prev, [task.id]: e.target.value }))
                            }
                            placeholder="Краткий итог выполнения"
                            disabled={done}
                          />
                        ) : (
                          <span>{task.result || '—'}</span>
                        )}
                      </td>
                      <td>
                        {done ? (
                          <span className="muted">Завершена</span>
                        ) : canEditOperational ? (
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            disabled={savingId === task.id}
                            onClick={() => handleComplete(task)}
                          >
                            {savingId === task.id ? 'Сохранение...' : 'Завершить'}
                          </button>
                        ) : (
                          <span className="muted">Только чтение</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
