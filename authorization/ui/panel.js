const element = id => document.getElementById(id);
const status = message => { element('status').textContent = message; };

function view(id) {
  for (const section of ['signin', 'activate', 'dashboard']) element(section).hidden = section !== id;
}

async function api(path, body) {
  const options = body === undefined ? {} : {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  };
  const response = await fetch('/api/' + path, options);
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || 'Falha ao processar a solicitação.');
  return result;
}

async function dashboard() {
  const state = await api('me');
  const list = element('devices');
  list.replaceChildren();
  for (const device of state.devices) {
    const item = document.createElement('li');
    item.textContent = device.device_id;
    list.append(item);
  }
  if (!state.devices.length) {
    const item = document.createElement('li');
    item.textContent = 'Nenhum computador cadastrado.';
    list.append(item);
  }
  element('admin').hidden = state.role !== 'administrator';
  view('dashboard');
}

function bindForm(id, callback) {
  element(id).addEventListener('submit', async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const submit = form.querySelector('button[type="submit"]');
    submit.disabled = true;
    status('');
    try {
      await callback(Object.fromEntries(new FormData(form)));
      form.reset();
    } catch (error) {
      status(error.message);
    } finally {
      form.querySelector('input[type="password"]')?.setAttribute('value', '');
      const password = form.querySelector('input[type="password"]');
      if (password) password.value = '';
      submit.disabled = false;
    }
  });
}

bindForm('login', async data => {
  await api('login', data);
  await dashboard();
});
bindForm('accept', async data => {
  await api('accept-invite', data);
  view('signin');
  status('Conta ativada. Entre com seu CPF e sua senha.');
});
bindForm('invite', async data => {
  element('invite-result').hidden = true;
  element('invite-token').value = '';
  const invite = await api('invites', data);
  element('invite-token').value = invite.token;
  element('invite-result').hidden = false;
});
element('show-invite').addEventListener('click', () => { status(''); view('activate'); });
element('show-login').addEventListener('click', () => { status(''); view('signin'); });
element('logout').addEventListener('click', async () => {
  try {
    await api('logout', {});
    element('invite-token').value = '';
    element('invite-result').hidden = true;
    status('');
    view('signin');
  } catch (error) {
    status(error.message);
  }
});
dashboard().catch(() => view('signin'));
