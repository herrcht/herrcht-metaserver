// Herrcht Metaserver — shared front-end behavior (vanilla JS, no build
// step): theme/language preference controls, logout, and the account page
// wiring (avatar selector, profile form, account ID copy, provider
// unlinking, account deletion). Page-specific data is injected by the
// server templates into window.MS_AVATAR_CATALOG, window.MS_AVATAR,
// window.MS_I18N, and window.MS_AUTHED.
(function () {
	'use strict';

	var root = document.documentElement;

	function csrfToken() {
		var meta = document.querySelector('meta[name="csrf-token"]');
		return meta ? meta.getAttribute('content') : '';
	}

	function patchPrefs(fields) {
		return fetch('/api/v1/account', {
			method: 'PATCH',
			headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken() },
			credentials: 'same-origin',
			body: JSON.stringify(fields)
		}).then(function (response) {
			return response.ok;
		}).catch(function () {
			return false;
		});
	}

	function markActiveButtons() {
		var theme = root.getAttribute('data-theme');
		document.querySelectorAll('[data-theme-set]').forEach(function (button) {
			button.setAttribute('aria-pressed', String(button.getAttribute('data-theme-set') === theme));
		});
		var lang = root.getAttribute('lang');
		document.querySelectorAll('[data-lang-set]').forEach(function (button) {
			button.setAttribute('aria-pressed', String(button.getAttribute('data-lang-set') === lang));
		});
	}

	function setTheme(theme) {
		root.setAttribute('data-theme', theme);
		try {
			localStorage.setItem('metaserver_theme', theme);
		} catch (err) { /* storage unavailable */ }
		document.cookie = 'metaserver_theme=' + theme + '; path=/; SameSite=Lax';
		markActiveButtons();
		if (window.MS_AUTHED) {
			patchPrefs({ theme_preference: theme });
		}
	}

	function setLang(lang) {
		try {
			localStorage.setItem('metaserver_lang', lang);
		} catch (err) { /* storage unavailable */ }
		document.cookie = 'metaserver_lang=' + lang + '; path=/; SameSite=Lax';
		if (window.MS_AUTHED) {
			// Persist to the database first, then reload the localized view.
			patchPrefs({ preferred_language: lang }).then(function () {
				window.location.reload();
			});
		} else {
			window.location.reload();
		}
	}

	document.querySelectorAll('[data-theme-set]').forEach(function (button) {
		button.addEventListener('click', function () {
			setTheme(button.getAttribute('data-theme-set'));
		});
	});
	document.querySelectorAll('[data-lang-set]').forEach(function (button) {
		button.addEventListener('click', function () {
			setLang(button.getAttribute('data-lang-set'));
		});
	});

	// Authenticated users sync their database preferences back to
	// localStorage so subsequent anonymous pages match their account.
	if (window.MS_AUTHED) {
		try {
			localStorage.setItem('metaserver_theme', root.getAttribute('data-theme'));
			localStorage.setItem('metaserver_lang', root.getAttribute('lang'));
		} catch (err) { /* storage unavailable */ }
	}
	markActiveButtons();

	// Header user menu (top-right). The trigger toggles the dropdown on
	// click/tap; outside clicks and Escape close it and return focus to
	// the trigger. Hover-open on precise pointer devices is handled by
	// the stylesheet, not here.
	function initUserMenu() {
		document.querySelectorAll('[data-user-menu]').forEach(function (menu) {
			var trigger = menu.querySelector('[data-user-menu-trigger]');
			var dropdown = menu.querySelector('[data-user-menu-dropdown]');
			if (!trigger || !dropdown) {
				return;
			}
			function open() {
				menu.classList.add('is-open');
				trigger.setAttribute('aria-expanded', 'true');
				dropdown.hidden = false;
			}
			function close() {
				menu.classList.remove('is-open');
				trigger.setAttribute('aria-expanded', 'false');
				dropdown.hidden = true;
				if (menu.matches(':hover')) {
					// The pointer is still over the menu: suppress the
					// CSS hover-open until it leaves so an explicit
					// close (click/Escape) is not immediately undone.
					menu.classList.add('is-hover-muted');
				}
			}
			menu.addEventListener('mouseleave', function () {
				menu.classList.remove('is-hover-muted');
			});
			trigger.addEventListener('click', function (event) {
				event.stopPropagation();
				if (dropdown.hidden) {
					open();
				} else {
					close();
				}
			});
			document.addEventListener('click', function (event) {
				if (!menu.contains(event.target)) {
					close();
				}
			});
			document.addEventListener('keydown', function (event) {
				if (event.key === 'Escape' && !dropdown.hidden) {
					close();
					trigger.focus();
				}
			});
		});
	}
	initUserMenu();

	// Logout (header dropdown and the account page Session card).
	document.querySelectorAll('#logout-form, [data-logout-form]').forEach(function (logoutForm) {
		logoutForm.addEventListener('submit', async function (event) {
			event.preventDefault();
			try {
				await fetch('/api/v1/auth/logout', {
					method: 'POST',
					headers: { 'X-CSRF-Token': csrfToken() },
					credentials: 'same-origin'
				});
			} catch (err) { /* best effort: the server clears the cookies anyway */ }
			window.location.href = '/';
		});
	});

	initCopyIdentifier();

	function initCopyIdentifier() {
		var copyButton = document.getElementById('copy-id');
		var identifierInput = document.getElementById('account-id');
		if (!copyButton || !identifierInput) {
			return;
		}
		var i18n = window.MS_I18N || {};
		var status = document.getElementById('copy-status');
		var clearTimer = null;

		function showCopied() {
			if (!status) {
				return;
			}
			status.textContent = i18n.copied || 'Copied.';
			clearTimeout(clearTimer);
			clearTimer = setTimeout(function () {
				status.textContent = '';
			}, 2000);
		}

		copyButton.addEventListener('click', function () {
			var value = identifierInput.value;
			if (navigator.clipboard && navigator.clipboard.writeText) {
				navigator.clipboard.writeText(value).then(showCopied).catch(function () {
					identifierInput.select();
					document.execCommand('copy');
					showCopied();
				});
				return;
			}
			identifierInput.select();
			document.execCommand('copy');
			showCopied();
		});
	}

	// Account page wiring (present only when the avatar selector exists).
	if (document.getElementById('avatar-selector') && window.MS_AVATAR_CATALOG) {
		initAccountPage();
	}

	function initAccountPage() {
		var i18n = window.MS_I18N || {};
		var avatarState = window.MS_AVATAR || {};
		var catalog = window.MS_AVATAR_CATALOG;
		var selector = document.getElementById('avatar-selector');

		function setStatus(id, text) {
			var el = document.getElementById(id);
			if (el) {
				el.textContent = text;
			}
		}

		function avatarQuery(state) {
			var params = new URLSearchParams();
			catalog.forEach(function (category) {
				params.set(category.key, state[category.key] || '');
			});
			return params.toString();
		}

		function updatePreview() {
			var live = document.getElementById('avatar-live');
			if (live) {
				live.src = '/api/v1/avatars/preview?' + avatarQuery(avatarState);
			}
		}

		function syncSelected() {
			selector.querySelectorAll('.part').forEach(function (button) {
				var category = button.getAttribute('data-category');
				var part = button.getAttribute('data-part');
				button.setAttribute('aria-pressed', String(avatarState[category] === part));
			});
		}

		function renderSelector() {
			selector.innerHTML = '';
			catalog.forEach(function (category) {
				var row = document.createElement('div');
				row.className = 'selector-row';
				var label = document.createElement('label');
				label.className = 'selector-label';
				label.textContent = category.label;
				row.appendChild(label);
				var segmented = category.key === 'head';
				var parts = document.createElement('div');
				parts.className = segmented ? 'parts segmented' : 'parts';
				category.parts.forEach(function (part) {
					var button = document.createElement('button');
					button.type = 'button';
					button.className = segmented ? 'part segment' : 'part';
					button.setAttribute('data-category', category.key);
					button.setAttribute('data-part', part.id);
					button.setAttribute('aria-pressed', String(avatarState[category.key] === part.id));
					if (part.color) {
						// Backgrounds, accents, and skin tones render as
						// circular color swatches with accessible labels.
						button.className = 'part part-swatch';
						button.style.backgroundColor = part.color;
						button.setAttribute('aria-label', part.label);
						button.title = part.label;
					} else {
						button.textContent = part.label;
					}
					button.addEventListener('click', function () {
						avatarState[category.key] = part.id;
						syncSelected();
						updatePreview();
					});
					parts.appendChild(button);
				});
				row.appendChild(parts);
				selector.appendChild(row);
			});
		}

		function patchAccount(body, statusId, successText) {
			return fetch('/api/v1/account', {
				method: 'PATCH',
				headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken() },
				credentials: 'same-origin',
				body: JSON.stringify(body)
			}).then(function (response) {
				if (response.ok) {
					setStatus(statusId, successText || i18n.saved || 'Saved.');
					return true;
				}
				setStatus(statusId, i18n.save_error || 'Could not save.');
				return false;
			}).catch(function () {
				setStatus(statusId, i18n.network_error || 'Network error.');
				return false;
			});
		}

		var nameForm = document.getElementById('name-form');
		if (nameForm) {
			nameForm.addEventListener('submit', function (event) {
				event.preventDefault();
				var name = document.getElementById('display-name').value;
				patchAccount({ display_name: name }, 'name-status');
			});
		}

		function refreshSavedAvatars() {
			// Keep the profile card and header avatar in sync with the
			// editor after a successful save, cache-busting the same
			// single avatar endpoint.
			var bust = '?v=' + Date.now();
			document.querySelectorAll('#avatar-main, .header-avatar').forEach(function (img) {
				var base = (img.getAttribute('src') || '').split('?')[0];
				if (base) {
					img.src = base + bust;
				}
			});
		}

		var saveAvatar = document.getElementById('avatar-save');
		if (saveAvatar) {
			saveAvatar.addEventListener('click', function () {
				patchAccount({ avatar_config: avatarState }, 'avatar-status').then(function (ok) {
					if (ok) {
						refreshSavedAvatars();
					}
				});
			});
		}

		var randomize = document.getElementById('avatar-random');
		if (randomize) {
			randomize.addEventListener('click', function () {
				catalog.forEach(function (category) {
					var parts = category.parts;
					avatarState[category.key] = parts[Math.floor(Math.random() * parts.length)].id;
				});
				syncSelected();
				updatePreview();
			});
		}

		document.querySelectorAll('[data-unlink]').forEach(function (button) {
			button.addEventListener('click', async function () {
				var provider = button.getAttribute('data-unlink');
				try {
					var response = await fetch('/api/v1/account/identities/' + provider, {
						method: 'DELETE',
						headers: { 'X-CSRF-Token': csrfToken() },
						credentials: 'same-origin'
					});
					if (response.status === 409) {
						setStatus('identity-status', i18n.unlink_keep_one || '');
						return;
					}
					if (response.ok) {
						window.location.reload();
						return;
					}
					setStatus('identity-status', i18n.unlink_error || '');
				} catch (err) {
					setStatus('identity-status', i18n.network_error || '');
				}
			});
		});

		var deleteButton = document.getElementById('delete-account');
		if (deleteButton) {
			deleteButton.addEventListener('click', async function () {
				if (!window.confirm(i18n.delete_confirm || 'Delete your account?')) {
					return;
				}
				try {
					await fetch('/api/v1/account', {
						method: 'DELETE',
						headers: { 'X-CSRF-Token': csrfToken() },
						credentials: 'same-origin'
					});
				} catch (err) { /* regardless of the network outcome, go home */ }
				window.location.href = '/';
			});
		}

		renderSelector();
		syncSelected();
		updatePreview();
	}
})();
