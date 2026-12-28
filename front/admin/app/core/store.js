/**
 * Lightweight reactive application store for org selection, theme, and toast notifications.
 */
class AppStore {
  constructor() {
    this._listeners = new Set();
    this._state = {
      orgId: sessionStorage.getItem('sm_active_org_id') || '',
      orgs: [],
      theme: localStorage.getItem('sm_theme') || 'dark',
      toasts: [],
    };
    document.documentElement.setAttribute('data-theme', this._state.theme);
  }

  get state() {
    return this._state;
  }

  subscribe(fn) {
    this._listeners.add(fn);
    return () => this._listeners.delete(fn);
  }

  _notify() {
    for (const fn of this._listeners) fn(this._state);
  }

  setOrgs(orgs) {
    let orgId = this._state.orgId;
    if (!orgId && orgs.length > 0) {
      orgId = orgs[0].organization_id;
      sessionStorage.setItem('sm_active_org_id', orgId);
    }
    this._state = { ...this._state, orgs, orgId };
    this._notify();
  }

  setOrgId(orgId) {
    sessionStorage.setItem('sm_active_org_id', orgId || '');
    this._state = { ...this._state, orgId };
    this._notify();
  }

  toggleTheme() {
    const theme = this._state.theme === 'dark' ? 'light' : 'dark';
    localStorage.setItem('sm_theme', theme);
    document.documentElement.setAttribute('data-theme', theme);
    this._state = { ...this._state, theme };
    this._notify();
  }

  toast(message, type = 'info') {
    const id = crypto.randomUUID();
    const toasts = [...this._state.toasts, { id, message, type }];
    this._state = { ...this._state, toasts };
    this._notify();
    setTimeout(() => {
      this._state = {
        ...this._state,
        toasts: this._state.toasts.filter((t) => t.id !== id),
      };
      this._notify();
    }, 4000);
  }
}

export const appStore = new AppStore();
