// The parts of the console: what they are called, who may see them, and which stand together.
import { can, me } from './lib';
import type { IconName } from './icons';
import type { TabList } from './ui';
import { tr } from './i18n.ts';

/** What one has to be allowed for a page; one of them is enough. */
const rights = {
  overview: ['tenant:read'], apps: ['application:read'], users: ['tenant:users.read'], groups: ['tenant:groups.read'], services: ['tenant:users.read'], sessions: ['tenant:users.read'],
  explorer: ['application:decisions.explain'], roles: ['tenant:read'], assignments: ['tenant:access.read'],
  requests: ['tenant:requests.approve', 'application:requests.approve', 'group:requests.approve', 'tenant:access.read'], reviews: ['tenant:access.read', 'tenant:reviews.write'], analysis: ['tenant:access.read'],
  authentication: ['tenant:read'], keys: ['tenant:keys.read'], connections: ['tenant:connections.read'], developers: ['application:read', 'tenant:read'], webhooks: ['tenant:webhooks.write'],
  audit: ['tenant:audit.read'], status: ['tenant:read'], organization: ['tenant:read'], tenants: ['tenant:read'],
} satisfies Record<string, string[]>;
type Key = keyof typeof rights; // a name that was translated is none
export const may = (key: string) => (key !== 'tenants' || me().tenant.slug === 'system') && !!rights[key as Key]?.some(x => can(x));

/** Pages that stand together under one entry of the navigation, as its tabs. */
const kin: [Key, string][][] = [
  [['roles', tr`Roles`], ['assignments', tr`Assignments`]],
  [['requests', tr`Requests`], ['reviews', tr`Access reviews`], ['analysis', tr`Insights`]],
  [['authentication', tr`Sign-in rules`], ['keys', tr`Signing keys`]],
];
export function together(now: string): TabList | undefined {
  const list = kin.find(l => l.some(([k]) => k === now))?.filter(([k]) => may(k));
  return list && list.length > 1 ? { now, list: list.map(([k, name]) => [name, k]) } : undefined;
}

export type Place = { icon: IconName; name: string; /** The first that one may see is where it leads. */ keys: Key[] };
export const nav: [string, Place[]][] = [
  ['', [{ icon: 'overview', name: tr`Overview`, keys: ['overview'] }, { icon: 'apps', name: tr`Applications`, keys: ['apps'] }]],
  [tr`Directory`, [{ icon: 'users', name: tr`Users`, keys: ['users'] }, { icon: 'groups', name: tr`Groups`, keys: ['groups'] }, { icon: 'services', name: tr`Service accounts`, keys: ['services'] }, { icon: 'sessions', name: tr`Sessions`, keys: ['sessions'] }]],
  [tr`Access`, [{ icon: 'explorer', name: tr`Access explorer`, keys: ['explorer'] }, { icon: 'roles', name: tr`Roles`, keys: ['roles', 'assignments'] }, { icon: 'governance', name: tr`Governance`, keys: ['requests', 'reviews', 'analysis'] }]],
  [tr`Authentication`, [{ icon: 'authentication', name: tr`Sign-in rules`, keys: ['authentication', 'keys'] }, { icon: 'connections', name: tr`Identity providers`, keys: ['connections'] }]],
  [tr`Build`, [{ icon: 'developers', name: tr`Developers`, keys: ['developers'] }, { icon: 'webhooks', name: tr`Webhooks`, keys: ['webhooks'] }]],
  [tr`Operate`, [{ icon: 'audit', name: tr`Audit log`, keys: ['audit'] }, { icon: 'status', name: tr`System status`, keys: ['status'] }, { icon: 'organization', name: tr`Settings`, keys: ['organization'] }, { icon: 'tenants', name: tr`Tenants`, keys: ['tenants'] }]],
];
