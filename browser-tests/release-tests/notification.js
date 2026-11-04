// Realm notification helpers for disposable native-server acceptance tests.
export const notificationPath = f => `${f.links}/configuration/notification`;
export async function notificationState(f, headers = {}) {
  return (await f.call(`${f.links}/configuration`, { headers })).notification;
}
export async function configureNotification(f, path = '/fast', state) {
  const previous = state ?? await notificationState(f);
  const result = await f.call(notificationPath(f), { method: 'PUT', data: {
    expectedId: previous.id, expectedRevision: previous.revision,
    url: path === null ? null : `http://127.0.0.1:8099${path}`,
  } });
  return { ...result.notification, secret: result.secret };
}
