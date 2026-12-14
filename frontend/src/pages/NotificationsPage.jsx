import { useEffect, useState } from 'react';
import { checkEscalations, listNotifications } from '../api';

const ROLE_LABELS = {
  ib_specialist: 'Специалист ИБ',
  sysadmin: 'Системный администратор',
  it_head: 'Руководитель ИТ',
  lawyer: 'Юрист',
  director: 'Директор',
  chief_accountant: 'Главный бухгалтер',
  foreman: 'Прораб',
  employee: 'Сотрудник',
  telegram: 'Telegram',
};

const KIND_LABELS = {
  escalation_30m: 'Просрочка 30 мин',
  escalation_director: 'Повторная эскалация директору',
  pdn_lawyer_notice: 'ПДн: уведомление юристу',
  pdn_accounting_notice: 'ПДн: уведомление бухгалтерии',
  urgent_dispatch_lawyer: 'Срочно: юристу',
  urgent_dispatch_chief_accountant: 'Срочно: главбуху',
  urgent_dispatch_director: 'Срочно: директору',
  warning_broadcast: 'Предупреждение персоналу',
  tg_incident_created: 'Telegram: новый инцидент',
  tg_incident_status: 'Telegram: смена статуса',
  tg_escalation_30m: 'Telegram: просрочка 30 мин',
  tg_escalation_director: 'Telegram: эскалация директору',
  tg_pdn_lawyer_notice: 'Telegram: ПДн юристу',
  tg_pdn_accounting_notice: 'Telegram: ПДн бухгалтерии',
  tg_test: 'Telegram: тест доставки',
};

function formatKind(kind) {
  if (KIND_LABELS[kind]) return KIND_LABELS[kind];
  if (kind?.startsWith('tg_urgent_dispatch_')) {
    const roleKey = kind.replace('tg_urgent_dispatch_', '');
    return `Telegram: срочно (${ROLE_LABELS[roleKey] || roleKey})`;
  }
  if (kind?.startsWith('urgent_dispatch_')) {
    const roleKey = kind.replace('urgent_dispatch_', '');
    return `Срочное уведомление (${ROLE_LABELS[roleKey] || roleKey})`;
  }
  return kind;
}

function formatDateTime(value) {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleString('ru-RU', { dateStyle: 'short', timeStyle: 'short' });
}

export default function NotificationsPage({ onOpenIncident }) {
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [checking, setChecking] = useState(false);
  const [info, setInfo] = useState('');
  const [error, setError] = useState('');

  const [q, setQ] = useState('');
  const [kind, setKind] = useState('');
  const [recipientRole, setRecipientRole] = useState('');
  const [incidentId, setIncidentId] = useState('');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [appliedFilters, setAppliedFilters] = useState({
    q: '',
    incident_id: '',
    date_from: '',
    date_to: '',
  });

  function buildFilters(overrides = appliedFilters) {
    const rawId = String(overrides.incident_id || '').trim();
    const parsedId = /^\d+$/.test(rawId) && Number(rawId) > 0 ? Number(rawId) : undefined;
    return {
      q: overrides.q || '',
      kind,
      recipient_role: recipientRole,
      incident_id: parsedId,
      date_from: overrides.date_from || undefined,
      date_to: overrides.date_to || undefined,
    };
  }

  async function loadNotifications(filters = buildFilters()) {
    setLoading(true);
    setError('');
    try {
      const data = await listNotifications(filters);
      setItems(data);
    } catch (err) {
      setError(err.message || 'Не удалось загрузить уведомления');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadNotifications(buildFilters(appliedFilters));
  }, [kind, recipientRole, appliedFilters]);

  function handleSearchSubmit(e) {
    e.preventDefault();
    const rawId = incidentId.trim();
    if (rawId && (!/^\d+$/.test(rawId) || Number(rawId) <= 0)) {
      setError('ID инцидента должен быть положительным целым числом');
      return;
    }
    const next = { q, incident_id: rawId, date_from: dateFrom, date_to: dateTo };
    if (
      next.q === appliedFilters.q &&
      next.incident_id === appliedFilters.incident_id &&
      next.date_from === appliedFilters.date_from &&
      next.date_to === appliedFilters.date_to
    ) {
      loadNotifications(buildFilters(next));
    } else {
      setAppliedFilters(next);
    }
  }

  function handleResetFilters() {
    setQ('');
    setKind('');
    setRecipientRole('');
    setIncidentId('');
    setDateFrom('');
    setDateTo('');
    setAppliedFilters({ q: '', incident_id: '', date_from: '', date_to: '' });
  }

  async function handleCheckEscalations() {
    setChecking(true);
    setError('');
    setInfo('');
    try {
      const created = await checkEscalations();
      const count = Array.isArray(created) ? created.length : 0;
      setInfo(
        count > 0
          ? `Создано новых уведомлений: ${count}`
          : 'Новых просрочек и неуведомлённых инцидентов с ПДн не найдено.'
      );
      await loadNotifications();
    } catch (err) {
      setError(err.message || 'Ошибка при проверке просрочек');
    } finally {
      setChecking(false);
    }
  }

  return (
    <div>
      <div className="page-header">
        <h1>Журнал уведомлений</h1>
        <button
          type="button"
          className="btn btn-primary"
          onClick={handleCheckEscalations}
          disabled={checking}
        >
          {checking ? 'Проверка...' : 'Проверить просрочки'}
        </button>
      </div>

      {error && <div className="alert alert-error">{error}</div>}
      {info && <div className="alert alert-info">{info}</div>}

      <div className="card">
        <form className="toolbar" onSubmit={handleSearchSubmit}>
          <input
            type="text"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Поиск по сообщению или получателю..."
            style={{ maxWidth: '280px' }}
          />
          <select value={kind} onChange={(e) => setKind(e.target.value)} style={{ maxWidth: '220px' }}>
            <option value="">Все типы</option>
            {Object.entries(KIND_LABELS).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
          <select
            value={recipientRole}
            onChange={(e) => setRecipientRole(e.target.value)}
            style={{ maxWidth: '220px' }}
          >
            <option value="">Все роли</option>
            {Object.entries(ROLE_LABELS).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
          <input
            type="number"
            min="1"
            step="1"
            value={incidentId}
            onChange={(e) => setIncidentId(e.target.value)}
            placeholder="ID инцидента"
            style={{ maxWidth: '130px' }}
          />
          <input
            type="date"
            value={dateFrom}
            onChange={(e) => setDateFrom(e.target.value)}
            style={{ maxWidth: '160px' }}
            aria-label="Дата с"
          />
          <input
            type="date"
            value={dateTo}
            onChange={(e) => setDateTo(e.target.value)}
            style={{ maxWidth: '160px' }}
            aria-label="Дата по"
          />
          <button type="submit" className="btn btn-dark">
            Найти
          </button>
          {(q || kind || recipientRole || incidentId || dateFrom || dateTo) && (
            <button type="button" className="btn" onClick={handleResetFilters}>
              Сбросить
            </button>
          )}
        </form>

        {loading ? (
          <div className="muted">Загрузка журнала...</div>
        ) : items.length === 0 ? (
          <div className="muted">Уведомлений пока нет.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Дата и время</th>
                  <th>Тип</th>
                  <th>Канал</th>
                  <th>Получатель</th>
                  <th>Роль</th>
                  <th>Инцидент</th>
                  <th>Сообщение</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id}>
                    <td>{formatDateTime(item.created_at)}</td>
                    <td>
                      <span className="badge">{formatKind(item.kind)}</span>
                    </td>
                    <td>
                      <span
                        className={`badge ${
                          item.status === 'failed'
                            ? 'severity-critical'
                            : item.channel === 'telegram'
                            ? 'status-new'
                            : ''
                        }`}
                      >
                        {item.channel || 'internal'}
                        {item.status === 'failed' ? ' (ошибка)' : ''}
                      </span>
                    </td>
                    <td>{item.recipient_name}</td>
                    <td>{ROLE_LABELS[item.recipient_role] || item.recipient_role}</td>
                    <td>
                      {item.incident_id ? (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => onOpenIncident && onOpenIncident(item.incident_id)}
                        >
                          #{item.incident_id}
                        </button>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                    <td>{item.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
