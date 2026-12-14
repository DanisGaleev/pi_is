import { useEffect, useState } from 'react';
import {
  createTelegramSubscription,
  deleteTelegramSubscription,
  discoverTelegramChats,
  getTelegramConfig,
  listTelegramSubscriptions,
  pollTelegramUpdates,
  sendTelegramTest,
  updateTelegramConfig,
  updateTelegramSubscription,
  verifyTelegramConnection,
} from '../api';

const ROLE_OPTIONS = [
  { value: '', label: 'Все роли' },
  { value: 'ib_specialist', label: 'Специалист ИБ' },
  { value: 'sysadmin', label: 'Системный администратор' },
  { value: 'it_head', label: 'Руководитель ИТ' },
  { value: 'lawyer', label: 'Юрист' },
  { value: 'director', label: 'Директор' },
  { value: 'chief_accountant', label: 'Главный бухгалтер' },
  { value: 'foreman', label: 'Прораб' },
  { value: 'employee', label: 'Сотрудник' },
];

const PDN_ALLOWED_ROLES = new Set([
  '',
  'ib_specialist',
  'it_head',
  'lawyer',
  'director',
  'chief_accountant',
]);

const SEVERITY_OPTIONS = [
  { value: 'low', label: 'Низкая и выше' },
  { value: 'medium', label: 'Средняя и выше' },
  { value: 'high', label: 'Высокая и выше' },
  { value: 'critical', label: 'Только критическая' },
];

export default function TelegramPage() {
  const [config, setConfig] = useState(null);
  const [subs, setSubs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [busyAction, setBusyAction] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [botToken, setBotToken] = useState('');
  const [enabled, setEnabled] = useState(false);
  const [appBaseUrl, setAppBaseUrl] = useState('');
  const [notifyCreate, setNotifyCreate] = useState(true);
  const [notifyStatus, setNotifyStatus] = useState(true);
  const [notifyEscalation, setNotifyEscalation] = useState(true);

  const [discovered, setDiscovered] = useState([]);
  const [testChatId, setTestChatId] = useState('');

  const [newSub, setNewSub] = useState({
    chat_id: '',
    label: '',
    role: '',
    min_severity: 'low',
    include_pdn: false,
  });

  async function loadAll() {
    setLoading(true);
    setError('');
    try {
      const [cfg, subsData] = await Promise.all([
        getTelegramConfig(),
        listTelegramSubscriptions(),
      ]);
      setConfig(cfg);
      setSubs(subsData);
      setBotToken(cfg.bot_token || '');
      setEnabled(Boolean(cfg.enabled));
      setAppBaseUrl(cfg.app_base_url || '');
      setNotifyCreate(cfg.notify_on_create !== false);
      setNotifyStatus(cfg.notify_on_status !== false);
      setNotifyEscalation(cfg.notify_on_escalation !== false);
    } catch (err) {
      setError(err.message || 'Не удалось загрузить настройки Telegram');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadAll();
  }, []);

  async function handleSaveConfig(e) {
    e.preventDefault();
    setSaving(true);
    setError('');
    setNotice('');
    try {
      const payload = {
        enabled,
        app_base_url: appBaseUrl.trim(),
        notify_on_create: notifyCreate,
        notify_on_status: notifyStatus,
        notify_on_escalation: notifyEscalation,
      };
      const trimmedToken = botToken.trim();
      if (trimmedToken && trimmedToken !== config?.bot_token) {
        payload.bot_token = trimmedToken;
      } else if (!trimmedToken && config?.has_token && config?.token_source === 'db') {
        payload.bot_token = '';
      }
      const updated = await updateTelegramConfig(payload);
      setConfig(updated);
      setBotToken(updated.bot_token || '');
      setNotice('Настройки Telegram сохранены');
    } catch (err) {
      setError(err.message || 'Не удалось сохранить настройки');
    } finally {
      setSaving(false);
    }
  }

  async function handleVerify() {
    setBusyAction('verify');
    setError('');
    setNotice('');
    try {
      const res = await verifyTelegramConnection();
      if (res.connected) {
        const username = res.bot?.username ? `@${res.bot.username}` : res.bot?.first_name || 'OK';
        setNotice(`Бот подключён: ${username}`);
      } else {
        setError(res.error || 'Соединение с ботом не подтверждено');
      }
    } catch (err) {
      setError(err.message || 'Не удалось проверить соединение');
    } finally {
      setBusyAction('');
    }
  }

  async function handleDiscover() {
    setBusyAction('discover');
    setError('');
    setNotice('');
    try {
      const chats = await discoverTelegramChats();
      setDiscovered(chats);
      if (chats.length === 0) {
        setNotice('Новых чатов не найдено — напишите боту сообщение /start и повторите');
      }
    } catch (err) {
      setError(err.message || 'Не удалось получить список чатов');
    } finally {
      setBusyAction('');
    }
  }

  async function handlePollCommands() {
    setBusyAction('poll');
    setError('');
    setNotice('');
    try {
      const res = await pollTelegramUpdates();
      setNotice(`Обработано команд: ${res.handled ?? 0} (получено обновлений: ${res.received ?? 0})`);
    } catch (err) {
      setError(err.message || 'Не удалось опросить обновления Telegram');
    } finally {
      setBusyAction('');
    }
  }

  async function handleSendTest() {
    setBusyAction('test');
    setError('');
    setNotice('');
    try {
      const res = await sendTelegramTest(testChatId.trim() || null);
      if (res.ok) {
        setNotice(`Тестовое сообщение отправлено (получателей: ${res.sent})`);
      } else {
        const firstErr = res.results?.find((r) => r.error)?.error;
        setError(firstErr || `Не удалось отправить сообщение (ошибок: ${res.failed ?? 1})`);
      }
    } catch (err) {
      setError(err.message || 'Не удалось отправить тестовое сообщение');
    } finally {
      setBusyAction('');
    }
  }

  async function handleCreateSub(e) {
    e.preventDefault();
    if (!newSub.chat_id.trim()) {
      setError('Укажите chat_id получателя');
      return;
    }
    setBusyAction('create_sub');
    setError('');
    setNotice('');
    try {
      await createTelegramSubscription({
        ...newSub,
        chat_id: newSub.chat_id.trim(),
        label: newSub.label.trim(),
        include_pdn: PDN_ALLOWED_ROLES.has(newSub.role) ? newSub.include_pdn : false,
      });
      setNewSub({ chat_id: '', label: '', role: '', min_severity: 'low', include_pdn: false });
      await loadAll();
      setNotice('Подписка добавлена');
    } catch (err) {
      setError(err.message || 'Не удалось добавить подписку');
    } finally {
      setBusyAction('');
    }
  }

  async function handleToggleSub(sub) {
    setBusyAction(`toggle_${sub.id}`);
    setError('');
    try {
      await updateTelegramSubscription(sub.id, { active: !sub.active });
      await loadAll();
    } catch (err) {
      setError(err.message || 'Не удалось обновить подписку');
    } finally {
      setBusyAction('');
    }
  }

  async function handleDeleteSub(sub) {
    setBusyAction(`delete_${sub.id}`);
    setError('');
    try {
      await deleteTelegramSubscription(sub.id);
      await loadAll();
    } catch (err) {
      setError(err.message || 'Не удалось удалить подписку');
    } finally {
      setBusyAction('');
    }
  }

  const canNewSubIncludePdn = PDN_ALLOWED_ROLES.has(newSub.role);

  if (loading) {
    return <div className="muted">Загрузка настроек Telegram...</div>;
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Уведомления в Telegram</h1>
          <div className="muted">
            Настройка бота BotFather и правил рассылки уведомлений по инцидентам
          </div>
        </div>
        {config && (
          <span className={`badge ${config.enabled ? 'status-new' : 'status-closed'}`}>
            {config.enabled ? 'Интеграция включена' : 'Интеграция выключена'}
          </span>
        )}
      </div>

      {error && <div className="alert alert-error">{error}</div>}
      {notice && <div className="alert alert-info">{notice}</div>}

      <div className="card">
        <div className="card-header">
          <h2 style={{ margin: 0 }}>Настройки бота</h2>
          {config?.token_source && (
            <span className="muted">
              Источник токена: {config.token_source === 'db' ? 'БД' : config.token_source === 'env' ? 'ENV' : 'не задан'}
            </span>
          )}
        </div>
        <form onSubmit={handleSaveConfig}>
          <div className="form-grid">
            <div className="form-field">
              <label htmlFor="tg-token">Токен бота (BotFather)</label>
              <input
                id="tg-token"
                type="text"
                value={botToken}
                onChange={(e) => setBotToken(e.target.value)}
                placeholder="123456:ABC-..."
              />
            </div>
            <div className="form-field">
              <label htmlFor="tg-base-url">Базовый URL приложения (для ссылок в сообщениях)</label>
              <input
                id="tg-base-url"
                type="text"
                value={appBaseUrl}
                onChange={(e) => setAppBaseUrl(e.target.value)}
                placeholder="https://pi-is.example.com"
              />
            </div>
          </div>

          <div className="form-grid" style={{ marginTop: 4, marginBottom: 8 }}>
            <label className="checkbox-label">
              <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
              <span>Уведомления включены</span>
            </label>
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={notifyCreate}
                onChange={(e) => setNotifyCreate(e.target.checked)}
              />
              <span>Уведомлять о создании инцидента</span>
            </label>
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={notifyStatus}
                onChange={(e) => setNotifyStatus(e.target.checked)}
              />
              <span>Уведомлять о смене статуса</span>
            </label>
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={notifyEscalation}
                onChange={(e) => setNotifyEscalation(e.target.checked)}
              />
              <span>Уведомлять об эскалации сроков</span>
            </label>
          </div>

          <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', marginTop: 10 }}>
            <button type="submit" className="btn btn-primary" disabled={saving || Boolean(busyAction)}>
              {saving ? 'Сохранение...' : 'Сохранить'}
            </button>
            <button type="button" className="btn" disabled={saving || Boolean(busyAction)} onClick={handleVerify}>
              {busyAction === 'verify' ? 'Проверка...' : 'Проверить соединение с ботом'}
            </button>
            <button type="button" className="btn" disabled={saving || Boolean(busyAction)} onClick={handlePollCommands}>
              {busyAction === 'poll' ? 'Опрос...' : 'Опросить команды бота'}
            </button>
          </div>
        </form>
      </div>

      <div className="card">
        <div className="card-header">
          <h2 style={{ margin: 0 }}>Получатели уведомлений ({subs.length})</h2>
        </div>

        {subs.length === 0 ? (
          <div className="muted">Подписок пока нет.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Chat ID</th>
                  <th>Метка</th>
                  <th>Роль</th>
                  <th>Важность от</th>
                  <th>ПДн</th>
                  <th>Статус</th>
                  <th>Действия</th>
                </tr>
              </thead>
              <tbody>
                {subs.map((s) => (
                  <tr key={s.id}>
                    <td className="mono">{s.chat_id}</td>
                    <td>{s.label || '—'}</td>
                    <td>{ROLE_OPTIONS.find((r) => r.value === s.role)?.label || 'Все роли'}</td>
                    <td>{SEVERITY_OPTIONS.find((sv) => sv.value === s.min_severity)?.label || s.min_severity}</td>
                    <td>{s.include_pdn ? 'Да' : 'Нет'}</td>
                    <td>
                      <span className={`badge ${s.active ? 'status-new' : 'status-closed'}`}>
                        {s.active ? 'Активна' : 'Пауза'}
                      </span>
                    </td>
                    <td>
                      <div style={{ display: 'flex', gap: '6px' }}>
                        <button type="button" className="btn btn-sm" disabled={Boolean(busyAction)} onClick={() => handleToggleSub(s)}>
                          {s.active ? 'Выключить' : 'Включить'}
                        </button>
                        <button type="button" className="btn btn-sm btn-danger" disabled={Boolean(busyAction)} onClick={() => handleDeleteSub(s)}>
                          Удалить
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <form onSubmit={handleCreateSub} style={{ marginTop: '16px', borderTop: '1px solid var(--border)', paddingTop: '14px' }}>
          <h3 style={{ marginBottom: 10 }}>Добавить получателя</h3>
          <div className="form-grid">
            <div className="form-field">
              <label htmlFor="sub-chat-id">Chat ID получателя *</label>
              <input
                id="sub-chat-id"
                type="text"
                value={newSub.chat_id}
                onChange={(e) => setNewSub({ ...newSub, chat_id: e.target.value })}
                placeholder="Например, 123456789 или -1001234567890"
                required
              />
            </div>
            <div className="form-field">
              <label htmlFor="sub-label">Метка</label>
              <input
                id="sub-label"
                type="text"
                value={newSub.label}
                onChange={(e) => setNewSub({ ...newSub, label: e.target.value })}
                placeholder="Например, дежурный ИБ"
              />
            </div>
            <div className="form-field">
              <label htmlFor="sub-role">Роль (фильтр доступа)</label>
              <select
                id="sub-role"
                value={newSub.role}
                onChange={(e) => {
                  const nextRole = e.target.value;
                  setNewSub({
                    ...newSub,
                    role: nextRole,
                    include_pdn: PDN_ALLOWED_ROLES.has(nextRole) ? newSub.include_pdn : false,
                  });
                }}
              >
                {ROLE_OPTIONS.map((r) => (
                  <option key={r.value} value={r.value}>
                    {r.label}
                  </option>
                ))}
              </select>
            </div>
            <div className="form-field">
              <label htmlFor="sub-severity">Минимальная важность</label>
              <select
                id="sub-severity"
                value={newSub.min_severity}
                onChange={(e) => setNewSub({ ...newSub, min_severity: e.target.value })}
              >
                {SEVERITY_OPTIONS.map((sv) => (
                  <option key={sv.value} value={sv.value}>
                    {sv.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="form-field">
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={canNewSubIncludePdn ? newSub.include_pdn : false}
                disabled={!canNewSubIncludePdn}
                onChange={(e) => setNewSub({ ...newSub, include_pdn: e.target.checked })}
              />
              <span>
                Включая инциденты с ПДн
                {!canNewSubIncludePdn && ' (недоступно для выбранной роли)'}
              </span>
            </label>
          </div>
          <button type="submit" className="btn btn-primary btn-sm" disabled={Boolean(busyAction)}>
            {busyAction === 'create_sub' ? 'Добавление...' : 'Добавить получателя'}
          </button>
        </form>

        <div className="grid-2" style={{ marginTop: '16px', borderTop: '1px solid var(--border)', paddingTop: '14px' }}>
          <div>
            <h3 style={{ marginBottom: 8 }}>Поиск chat_id</h3>
            <button type="button" className="btn btn-sm" disabled={Boolean(busyAction)} onClick={handleDiscover}>
              {busyAction === 'discover' ? 'Поиск...' : 'Найти новые chat_id (по сообщениям боту)'}
            </button>
            {discovered.length > 0 && (
              <ul className="timeline" style={{ marginTop: '8px' }}>
                {discovered.map((c) => (
                  <li key={c.chat_id} className="timeline-item">
                    chat_id: <strong className="mono">{c.chat_id}</strong> — {c.title || c.username || 'без названия'}
                    {c.already_subscribed && <span className="badge" style={{ marginLeft: 6 }}>уже добавлен</span>}
                    <button
                      type="button"
                      className="btn btn-sm"
                      style={{ marginLeft: '8px' }}
                      onClick={() => setNewSub({ ...newSub, chat_id: String(c.chat_id), label: c.title || c.username || '' })}
                    >
                      Использовать
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div>
            <h3 style={{ marginBottom: 8 }}>Проверка доставки</h3>
            <div className="form-field">
              <label htmlFor="test-chat-id">Тестовое сообщение в chat_id</label>
              <input
                id="test-chat-id"
                type="text"
                value={testChatId}
                onChange={(e) => setTestChatId(e.target.value)}
                placeholder="Chat ID или пусто для всех активных"
              />
            </div>
            <button type="button" className="btn btn-sm" disabled={Boolean(busyAction)} onClick={handleSendTest}>
              {busyAction === 'test' ? 'Отправка...' : 'Отправить тест'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
