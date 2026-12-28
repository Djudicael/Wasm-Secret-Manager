import { authService } from '../auth/auth-service.js';

const routes = [
  { path: '/login', component: 'login-page', public: true },
  { path: '/callback', component: 'callback-page', public: true },
  { path: '/', component: 'dashboard-page' },
  { path: '/secrets', component: 'secrets-page' },
  { path: '/secrets/:id', component: 'secret-detail-page' },
  { path: '/runs', component: 'runs-page' },
  { path: '/leases', component: 'leases-page' },
  { path: '/policies', component: 'policies-page' },
  { path: '/audit', component: 'audit-page' },
  { path: '/system', component: 'system-page' },
];

function matchRoute(pathname) {
  const clean = pathname.replace(/\/+$/, '') || '/';
  for (const route of routes) {
    const rParts = route.path.split('/').filter(Boolean);
    const pParts = clean.split('/').filter(Boolean);
    if (rParts.length !== pParts.length) continue;
    const params = {};
    let ok = true;
    for (let i = 0; i < rParts.length; i++) {
      if (rParts[i].startsWith(':')) {
        params[rParts[i].slice(1)] = decodeURIComponent(pParts[i]);
      } else if (rParts[i] !== pParts[i]) {
        ok = false;
        break;
      }
    }
    if (ok) return { route, params };
  }
  return { route: routes[2], params: {} };
}

export function navigate(path) {
  if (window.location.pathname !== path) {
    window.history.pushState({}, '', path);
  }
  window.dispatchEvent(new CustomEvent('sm:route-change'));
}

class RouterOutlet extends HTMLElement {
  connectedCallback() {
    this._onNav = () => this._renderRoute();
    window.addEventListener('popstate', this._onNav);
    window.addEventListener('sm:route-change', this._onNav);
    this._renderRoute();
  }

  disconnectedCallback() {
    window.removeEventListener('popstate', this._onNav);
    window.removeEventListener('sm:route-change', this._onNav);
  }

  _renderRoute() {
    const { route, params } = matchRoute(window.location.pathname);
    if (!route.public && !authService.isAuthenticated()) {
      navigate('/login');
      return;
    }
    const el = document.createElement(route.component);
    el.routeParams = params;
    this.replaceChildren(el);
  }
}

customElements.define('router-outlet', RouterOutlet);
