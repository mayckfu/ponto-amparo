import 'package:flutter/services.dart';
import 'package:flutter_hbb/models/platform_model.dart';

const smsReceiverStartupOption = 'sms-receiver-startup';
const smsReceiverStartupArgument = '--sms-startup';
const _host = MethodChannel('org.rustdesk.rustdesk/host');

Future<void> configureSmsReceiverTray() async {
  final enabled =
      bind.mainGetLocalOption(key: smsReceiverStartupOption) == 'enabled';
  await _host.invokeMethod<void>('setSmsTrayOnClose', enabled);
}

Future<bool> hideSmsReceiverInTray() async =>
    await _host.invokeMethod<bool>('hideSmsInTray') ?? false;

Future<void> quitSmsReceiver() => _host.invokeMethod<void>('quitSmsReceiver');
