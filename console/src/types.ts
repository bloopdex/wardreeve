// The types of the API, and what JSON Schema leaves open.
import type { Row } from './schema';
export type * from './schema';
export type AuditRow = Row & { data: Record<string, any>; personal?: Record<string, any> };
/** What an application says its objects are. */
export type Model = {
  types?: Record<string, { relations?: Record<string, { subjects?: string[]; implies?: string[] }>; actions?: Record<string, string[]>; attributes?: Record<string, string>; approve?: string }>;
  principal?: Record<string, string>;
  context?: Record<string, string>;
};
