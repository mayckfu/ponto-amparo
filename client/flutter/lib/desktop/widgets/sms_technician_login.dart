import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart' show showToast;
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/utils/sms_receiver_tray.dart';
import 'package:http/http.dart' as http;

const _originKey = 'sms-ti-panel-origin';
const _sessionKey = 'sms-ti-session-in-memory';

class SmsTechnicianLogin extends StatefulWidget {
  const SmsTechnicianLogin({super.key});

  @override
  State<SmsTechnicianLogin> createState() => _SmsTechnicianLoginState();
}

class _SmsTechnicianLoginState extends State<SmsTechnicianLogin> {
  final _cpf = TextEditingController();
  final _password = TextEditingController();
  String _status = '';
  String _session = '';
  bool _busy = false;

  @override
  void dispose() {
    _cpf.dispose();
    _password.dispose();
    super.dispose();
  }

  Future<http.Response> _post(String path, Map<String, String> data,
      {String session = ''}) async {
    final origin = bind.mainGetLocalOption(key: _originKey);
    final url = Uri.tryParse(origin);
    if (url == null || url.scheme != 'https' || url.origin != origin) {
      throw StateError('Painel do TI indisponível nesta compilação.');
    }
    final request = http.Request('POST', url.resolve(path))
      ..followRedirects = false
      ..headers['Origin'] = origin
      ..headers['Content-Type'] = 'application/json'
      ..body = jsonEncode(data);
    if (session.isNotEmpty) {
      request.headers['Cookie'] = '__Host-sms-ti=$session';
    }
    final client = http.Client();
    try {
      return await http.Response.fromStream(await client.send(request))
          .timeout(const Duration(seconds: 12));
    } finally {
      client.close();
    }
  }

  Future<void> _login() async {
    setState(() {
      _busy = true;
      _status = '';
    });
    try {
      final response = await _post('/api/login', {
        'cpf': _cpf.text.trim(),
        'password': _password.text,
      });
      final cookie = response.headers['set-cookie'];
      final match = RegExp(r'^__Host-sms-ti=([A-Za-z0-9_-]{43});')
          .firstMatch(cookie ?? '');
      if (response.statusCode != 200 || match == null) {
        throw StateError('CPF ou senha inválidos, ou conta indisponível.');
      }
      if (!mounted) return;
      final session = match.group(1)!;
      await bind.mainSetLocalOption(key: _sessionKey, value: session);
      if (mounted) setState(() => _session = session);
    } on StateError catch (error) {
      if (mounted) setState(() => _status = error.message.toString());
    } catch (_) {
      if (mounted) setState(() => _status = 'O painel do TI não respondeu.');
    } finally {
      if (mounted) {
        _password.clear();
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _logout() async {
    final session = _session;
    setState(() {
      _session = '';
      _busy = true;
      _status = '';
    });
    await bind.mainSetLocalOption(key: _sessionKey, value: '');
    try {
      await _post('/api/logout', {}, session: session);
    } catch (_) {
      if (mounted) {
        setState(() => _status =
            'Login encerrado aqui. A sessão do painel expira automaticamente.');
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.fromLTRB(18, 8, 18, 14),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text('Painel do TI', style: Theme.of(context).textTheme.titleMedium),
          if (_session.isEmpty) ...[
            TextField(
              controller: _cpf,
              keyboardType: TextInputType.number,
              autofillHints: const [AutofillHints.username],
              decoration: const InputDecoration(labelText: 'CPF'),
            ),
            TextField(
              controller: _password,
              obscureText: true,
              enableSuggestions: false,
              autocorrect: false,
              decoration: const InputDecoration(labelText: 'Senha'),
              onSubmitted: (_) {
                if (!_busy) unawaited(_login());
              },
            ),
            const SizedBox(height: 10),
            FilledButton(
              onPressed: _busy ? null : _login,
              child: const Text('Entrar'),
            ),
          ] else ...[
            const Text('Sessão do TI ativa. Use o ID de um PC cadastrado.'),
            OutlinedButton(onPressed: _busy ? null : _logout,
                child: const Text('Sair')),
          ],
          if (_status.isNotEmpty) Text(_status),
        ],
      ),
    );
  }
}

class SmsReceiverStartup extends StatefulWidget {
  const SmsReceiverStartup({super.key});

  @override
  State<SmsReceiverStartup> createState() => _SmsReceiverStartupState();
}

class _SmsReceiverStartupState extends State<SmsReceiverStartup> {
  static const _key = smsReceiverStartupOption;
  late String _status = bind.mainGetLocalOption(key: _key);
  bool _busy = false;

  Future<void> _change(bool enabled) async {
    setState(() => _busy = true);
    try {
      final value = enabled ? 'enabled' : 'disabled';
      await bind.mainSetLocalOption(key: _key, value: value);
      await configureSmsReceiverTray();
      if (!mounted) return;
      setState(() => _status = bind.mainGetLocalOption(key: _key));
      if (_status != value) {
        showToast('Não foi possível alterar. Encerre o atendimento e tente novamente.');
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_status != 'enabled' && _status != 'disabled') {
      return const SizedBox.shrink();
    }
    return SwitchListTile(
      dense: true,
      title: const Text('Iniciar com o Windows'),
      subtitle: const Text('O suporte fica na bandeja ao entrar no Windows ou fechar a janela.'),
      value: _status == 'enabled',
      onChanged: _busy ? null : _change,
    );
  }
}

class SmsEnrollmentPrompt extends StatefulWidget {
  const SmsEnrollmentPrompt({super.key});

  @override
  State<SmsEnrollmentPrompt> createState() => _SmsEnrollmentPromptState();
}

class _SmsEnrollmentPromptState extends State<SmsEnrollmentPrompt> {
  late final Timer _refresh;
  String _pending = '';

  @override
  void initState() {
    super.initState();
    _refresh = Timer.periodic(const Duration(milliseconds: 400), (_) {
      final current = bind.mainGetLocalOption(key: 'sms-ti-enrollment-pending');
      if (current != _pending && mounted) setState(() => _pending = current);
    });
  }

  @override
  void dispose() {
    _refresh.cancel();
    super.dispose();
  }

  Future<void> _decide(bool allow) async {
    final nonce = _pending;
    setState(() => _pending = '');
    await bind.mainSetLocalOption(
      key: 'sms-ti-enrollment-decision',
      value: '${allow ? 'accept' : 'decline'}:$nonce',
    );
  }

  @override
  Widget build(BuildContext context) {
    if (_pending.isEmpty) return const SizedBox.shrink();
    return Padding(
      padding: const EdgeInsets.fromLTRB(18, 6, 18, 12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          const Text('O TI solicitou o cadastro deste PC. Autorize somente se você confirmou a solicitação com o técnico.'),
          const SizedBox(height: 8),
          FilledButton(onPressed: () => _decide(true),
              child: const Text('Autorizar cadastro')),
          TextButton(onPressed: () => _decide(false),
              child: const Text('Recusar')),
        ],
      ),
    );
  }
}
