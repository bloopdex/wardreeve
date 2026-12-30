// The parts of the console: what they are called, who may see them, and which stand together.
import { can, me } from './lib';
import type { IconName } from './icons';
import type { TabList } from './ui';

/** What one has to be allowed for a page; one of them is enough. */
const rights: Record<string, string[]> = {
  overview: ['tenant:read'], apps: ['application:read'], users: ['tenant:users.read'], groups: ['tenant:groups.read'], services: ['tenant:users.read'], sessions: ['tenant:users.read'],
  explorer: ['application:decisions.explain'], roles: ['tenant:read'], assignments: ['tenant:access.read'],
  requests: ['tenant:requests.approve', 'application:requests.approve', 'group:requests.approve', 'tenant:access.read'], reviews: ['tenant:access.read', 'tenant:reviews.write'], analysis: ['tenant:access.read'],
  authentication: ['tenant:read'], keys: ['tenant:keys.read'], connections: ['tenant:connections.read'], developers: ['application:read', 'tenant:read'], webhooks: ['tenant:webhooks.write'],
  audit: ['tenant:audit.read'], status: ['tenant:read'], organization: ['tenant:read'], tenants: ['tenant:read'],
};
export const may = (key: string) => (key !== 'tenants' || me().tenant.slug === 'system') && !!rights[key]?.some(x => can(x));

/** Pages that stand together under one entry of the navigation, as its tabs. */
const kin: [string, string][][] = [
  [['roles', 'Roles'], ['assignments', 'Assignments']],
  [['requests', 'Requests'], ['reviews', 'Access reviews'], ['analysis', 'Insights']],
  [['authentication', 'Sign-in rules'], ['keys', 'Signing keys']],
];
export function together(now: string): TabList | undefined {
  const list = kin.find(l => l.some(([k]) => k === now))?.filter(([k]) => may(k));
  return list && list.length > 1 ? { now, list: list.map(([k, name]) => [name, k]) } : undefined;
}

export type Place = { icon: IconName; name: string; /** The first that one may see is where it leads. */ keys: string[] };
export const nav: [string, Place[]][] = [
  ['', [{ icon: 'overview', name: 'Overview', keys: ['overview'] }, { icon: 'apps', name: 'Applications', keys: ['apps'] }]],
  ['Directory', [{ icon: 'users', name: 'Users', keys: ['users'] }, { icon: 'groups', name: 'Groups', keys: ['groups'] }, { icon: 'services', name: 'Service accounts', keys: ['services'] }, { icon: 'sessions', name: 'Sessions', keys: ['sessions'] }]],
  ['Access', [{ icon: 'explorer', name: 'Access explorer', keys: ['explorer'] }, { icon: 'roles', name: 'Roles', keys: ['roles', 'assignments'] }, { icon: 'governance', name: 'Governance', keys: ['requests', 'reviews', 'analysis'] }]],
  ['Authentication', [{ icon: 'authentication', name: 'Sign-in rules', keys: ['authentication', 'keys'] }, { icon: 'connections', name: 'Identity providers', keys: ['connections'] }]],
  ['Build', [{ icon: 'developers', name: 'Developers', keys: ['developers'] }, { icon: 'webhooks', name: 'Webhooks', keys: ['webhooks'] }]],
  ['Operate', [{ icon: 'audit', name: 'Audit log', keys: ['audit'] }, { icon: 'status', name: 'System status', keys: ['status'] }, { icon: 'organization', name: 'Settings', keys: ['organization'] }, { icon: 'tenants', name: 'Tenants', keys: ['tenants'] }]],
];
