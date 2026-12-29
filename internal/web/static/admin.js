// Herrcht Metaserver — admin RBAC page behavior (vanilla JS, zero build
// step). The server injects window.MS_RBAC with the permission catalog,
// the current roles, and the localized UI strings. All mutations go
// through the /api/v1/admin/* API with the double-submit CSRF token.
(function () {
	'use strict';

	var data = window.MS_RBAC;
	if (!data) {
		return;
	}
	var permissions = data.permissions || [];
	var roles = data.roles || [];
	var i18n = data.i18n || {};

	function csrfToken() {
		var meta = document.querySelector('meta[name="csrf-token"]');
		return meta ? meta.getAttribute('content') : '';
	}

	function setStatus(id, text, isError) {
		var el = document.getElementById(id);
		if (el) {
			el.textContent = text || '';
			el.className = isError ? 'error' : 'muted';
		}
	}

	function request(method, path, body) {
		var headers = { 'X-CSRF-Token': csrfToken() };
		var options = { method: method, headers: headers, credentials: 'same-origin' };
		if (body !== undefined) {
			headers['Content-Type'] = 'application/json';
			options.body = JSON.stringify(body);
		}
		return fetch(path, options).then(function (response) {
			return response.json().catch(function () {
				return null;
			}).then(function (parsed) {
				return { ok: response.ok, status: response.status, body: parsed };
			});
		});
	}

	// --- Roles ------------------------------------------------------------

	var rolesList = document.getElementById('roles-list');
	var roleForm = document.getElementById('role-form');
	var editingRoleID = null; // null = create mode

	function permissionCodes(role) {
		return role.permissions || [];
	}

	function renderRoles() {
		rolesList.innerHTML = '';
		roles.forEach(function (role) {
			var li = document.createElement('li');

			var info = document.createElement('span');
			info.className = 'admin-role-info';
			var title = document.createElement('strong');
			title.textContent = role.code;
			info.appendChild(title);
			if (role.is_system) {
				var badge = document.createElement('span');
				badge.className = 'badge';
				badge.textContent = role.code === 'ADMIN'
					? (i18n.immutable || 'System · Immutable')
					: (i18n.system || 'System');
				info.appendChild(badge);
			}
			var meta = document.createElement('span');
			meta.className = 'muted';
			meta.textContent = role.name + ' · ' + (i18n.permissions || 'Permissions') + ': ' +
				(permissionCodes(role).length) + ' · ' + (i18n.user_count || 'Users') + ': ' + (role.user_count || 0);
			info.appendChild(meta);
			li.appendChild(info);

			var actions = document.createElement('span');
			actions.className = 'admin-row-actions';

			// The built-in ADMIN role is immutable: its Edit action is
			// rendered disabled with an explanatory tooltip, and the API
			// rejects mutations as well.
			var editButton = document.createElement('button');
			editButton.type = 'button';
			editButton.className = 'button secondary compact';
			editButton.textContent = i18n.edit || 'Edit';
			if (role.code === 'ADMIN') {
				editButton.disabled = true;
				editButton.setAttribute('aria-disabled', 'true');
				editButton.title = i18n.cannot_edit_admin || 'The ADMIN role cannot be edited.';
			} else {
				editButton.addEventListener('click', function () {
					openRoleForm(role);
				});
			}
			actions.appendChild(editButton);

			if (!role.is_system) {
				var deleteButton = document.createElement('button');
				deleteButton.type = 'button';
				deleteButton.className = 'button danger';
				deleteButton.textContent = i18n.delete || 'Delete';
				deleteButton.addEventListener('click', function () {
					deleteRole(role);
				});
				actions.appendChild(deleteButton);
			}
			li.appendChild(actions);

			rolesList.appendChild(li);
		});
	}

	function permissionCheckboxes(selected) {
		var container = document.getElementById('role-permissions');
		container.innerHTML = '';
		permissions.forEach(function (permission) {
			var label = document.createElement('label');
			label.className = 'check';
			var input = document.createElement('input');
			input.type = 'checkbox';
			input.value = permission.code;
			input.checked = selected.indexOf(permission.code) !== -1;
			label.appendChild(input);
			var text = document.createElement('span');
			text.textContent = permission.code;
			text.title = permission.description;
			label.appendChild(text);
			container.appendChild(label);
		});
	}

	function openRoleForm(role) {
		if (role && role.code === 'ADMIN') {
			// Defensive: the built-in ADMIN role is immutable and its
			// Edit action is disabled, so this is never reachable.
			return;
		}
		editingRoleID = role ? role.id : null;
		document.getElementById('role-form-title').textContent =
			role ? (i18n.edit || 'Edit') + ' — ' + role.code : (i18n.new_role || 'New role');
		document.getElementById('role-code').value = role ? role.code : '';
		document.getElementById('role-code').disabled = Boolean(role); // codes are immutable
		document.getElementById('role-name').value = role ? role.name : '';
		document.getElementById('role-description').value = role ? (role.description || '') : '';
		document.getElementById('role-priority').value = role ? role.priority : 0;
		permissionCheckboxes(role ? permissionCodes(role) : []);
		roleForm.hidden = false;
		roleForm.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
	}

	function closeRoleForm() {
		roleForm.hidden = true;
		editingRoleID = null;
	}

	function selectedPermissions() {
		var boxes = document.querySelectorAll('#role-permissions input[type="checkbox"]:checked');
		var codes = [];
		boxes.forEach(function (box) {
			codes.push(box.value);
		});
		return codes;
	}

	roleForm.addEventListener('submit', function (event) {
		event.preventDefault();
		var payload = {
			name: document.getElementById('role-name').value,
			description: document.getElementById('role-description').value,
			priority: parseInt(document.getElementById('role-priority').value, 10) || 0,
			permissions: selectedPermissions()
		};
		var promise;
		if (editingRoleID === null) {
			payload.code = document.getElementById('role-code').value;
			promise = request('POST', '/api/v1/admin/roles', payload);
		} else {
			promise = request('PATCH', '/api/v1/admin/roles/' + editingRoleID, payload);
		}
		promise.then(function (result) {
			if (!result.ok) {
				setStatus('role-status', i18n.admin_error || 'The operation failed.', true);
				return;
			}
			setStatus('role-status', i18n.role_saved || 'Role saved.', false);
			closeRoleForm();
			window.location.reload();
		});
	});

	document.getElementById('role-cancel').addEventListener('click', closeRoleForm);
	document.getElementById('role-create-button').addEventListener('click', function () {
		openRoleForm(null);
	});

	function deleteRole(role) {
		if (!window.confirm(i18n.confirm_delete_role || 'Delete this role?')) {
			return;
		}
		request('DELETE', '/api/v1/admin/roles/' + role.id).then(function (result) {
			if (!result.ok) {
				setStatus('role-status', i18n.admin_error || 'The operation failed.', true);
				return;
			}
			setStatus('role-status', i18n.role_deleted || 'Role deleted.', false);
			window.location.reload();
		});
	}

	// --- User lookup & assignment ------------------------------------------

	var searchInput = document.getElementById('user-search-input');
	var searchResults = document.getElementById('user-search-results');

	function renderUserResult(user) {
		var li = document.createElement('li');
		li.className = 'admin-user-row';

		var info = document.createElement('span');
		info.textContent = user.id + ' — ' + user.display_name;
		li.appendChild(info);

		var panel = document.createElement('div');
		panel.className = 'admin-assign-panel';
		panel.hidden = true;

		var currentLabel = document.createElement('p');
		currentLabel.className = 'muted';
		currentLabel.textContent = i18n.current_roles || 'Current roles';
		panel.appendChild(currentLabel);
		var currentRoles = document.createElement('span');
		currentRoles.className = 'muted';
		panel.appendChild(currentRoles);

		var boxes = document.createElement('div');
		boxes.className = 'role-checks';
		panel.appendChild(boxes);

		var saveButton = document.createElement('button');
		saveButton.type = 'button';
		saveButton.className = 'button';
		saveButton.textContent = i18n.save_roles || 'Save roles';
		panel.appendChild(saveButton);

		var toggle = document.createElement('button');
		toggle.type = 'button';
		toggle.className = 'button';
		toggle.textContent = i18n.assign_roles || 'Assign roles';
		toggle.addEventListener('click', function () {
			if (!panel.hidden) {
				panel.hidden = true;
				return;
			}
			panel.hidden = false;
			request('GET', '/api/v1/admin/users/' + user.id).then(function (result) {
				if (!result.ok || !result.body) {
					setStatus('user-status', i18n.admin_error || 'The operation failed.', true);
					return;
				}
				currentRoles.textContent = (result.body.roles || [])
					.map(function (role) { return role.code; })
					.join(', ') || '—';
				boxes.innerHTML = '';
				roles.forEach(function (role) {
					var label = document.createElement('label');
					label.className = 'check';
					var input = document.createElement('input');
					input.type = 'checkbox';
					input.value = String(role.id);
					input.checked = (result.body.roles || []).some(function (assigned) {
						return assigned.id === role.id;
					});
					label.appendChild(input);
					var text = document.createElement('span');
					text.textContent = role.code;
					label.appendChild(text);
					boxes.appendChild(label);
				});
				saveButton.onclick = function () {
					var roleIDs = [];
					boxes.querySelectorAll('input[type="checkbox"]:checked').forEach(function (box) {
						roleIDs.push(parseInt(box.value, 10));
					});
					request('PUT', '/api/v1/admin/users/' + user.id + '/roles', { role_ids: roleIDs })
						.then(function (saveResult) {
							if (!saveResult.ok) {
								if (saveResult.status === 409) {
									setStatus('user-status', i18n.keep_last_admin || '', true);
								} else {
									setStatus('user-status', i18n.admin_error || 'The operation failed.', true);
								}
								return;
							}
							setStatus('user-status', i18n.roles_updated || 'Roles updated.', false);
							window.location.reload();
						});
				};
			});
		});
		li.appendChild(toggle);
		li.appendChild(panel);
		searchResults.appendChild(li);
	}

	function runSearch() {
		var query = searchInput.value.trim();
		setStatus('user-status', '', false);
		request('GET', '/api/v1/admin/users?query=' + encodeURIComponent(query) + '&page=0&size=20')
			.then(function (result) {
				if (!result.ok || !result.body) {
					setStatus('user-status', i18n.admin_error || 'The operation failed.', true);
					return;
				}
				searchResults.innerHTML = '';
				var items = result.body.items || [];
				if (items.length === 0) {
					var empty = document.createElement('li');
					empty.className = 'muted';
					empty.textContent = i18n.no_results || 'No accounts found.';
					searchResults.appendChild(empty);
					return;
				}
				items.forEach(renderUserResult);
			});
	}

	document.getElementById('user-search-button').addEventListener('click', runSearch);
	searchInput.addEventListener('keydown', function (event) {
		if (event.key === 'Enter') {
			event.preventDefault();
			runSearch();
		}
	});

	renderRoles();
})();