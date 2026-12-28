import { render } from 'lit-html';

/**
 * Base Custom Element using open shadow DOM + lit-html + AbortController lifecycle.
 */
export class BaseComponent extends HTMLElement {
  constructor() {
    super();
    this._state = {};
    this._abort = null;
    this.attachShadow({ mode: 'open' });
  }

  get signal() {
    if (!this._abort) {
      this._abort = new AbortController();
    }
    return this._abort.signal;
  }

  connectedCallback() {
    this._abort = new AbortController();
    this._render();
  }

  disconnectedCallback() {
    if (this._abort) {
      this._abort.abort();
      this._abort = null;
    }
  }

  setState(patch) {
    this._state = { ...this._state, ...patch };
    this._render();
  }

  template() {
    return null;
  }

  _render() {
    if (!this.shadowRoot) return;
    if (!this._styleLink) {
      this._styleLink = document.createElement('link');
      this._styleLink.rel = 'stylesheet';
      this._styleLink.href = '/style/bundle.css';
      this._mount = document.createElement('div');
      this.shadowRoot.append(this._styleLink, this._mount);
    }
    try {
      const tpl = this.template();
      if (tpl !== null) {
        render(tpl, this._mount);
      }
    } catch (err) {
      console.error('Component render error:', err);
    }
  }
}
