using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using MarcusW.VncClient.Protocol.Implementation.MessageTypes.Outgoing;
using Microsoft.Extensions.Logging;

namespace MarcusW.VncClient.Avalonia
{
    public partial class VncView
    {
        private readonly HashSet<KeySymbol> _pressedKeys = new HashSet<KeySymbol>();
        private bool _pasteShortcutHandled;

        /// <inheritdoc />
        protected override void OnTextInput(TextInputEventArgs e)
        {
            base.OnTextInput(e);
            if (ViewOnly || e.Handled)
                return;

            // Get connection
            RfbConnection? connection = Connection;
            if (connection == null)
                return;

            // Send chars one by one
            string? text = e.Text;
            if (string.IsNullOrEmpty(text))
            {
                e.Handled = true;
                return;
            }

            foreach (char c in text)
            {
                KeySymbol keySymbol = KeyMapping.GetSymbolFromChar(c);

                // Press and release key
                if (!connection.EnqueueMessage(new KeyEventMessage(true, keySymbol)))
                    break;
                connection.EnqueueMessage(new KeyEventMessage(false, keySymbol));
            }

            e.Handled = true;
        }

        /// <inheritdoc />
        protected override void OnKeyDown(KeyEventArgs e)
        {
            base.OnKeyDown(e);
            if (ViewOnly || e.Handled || e.Key == Key.None)
                return;

            if (IsPasteShortcut(e) && Connection is { } connection)
            {
                _pasteShortcutHandled = true;
                e.Handled = true;
                SendClipboardTextToServer(connection);
                return;
            }

            // Send key press
            if (!HandleKeyEvent(true, e.Key, e.KeyModifiers))
                return;

            e.Handled = true;
        }

        /// <inheritdoc />
        protected override void OnKeyUp(KeyEventArgs e)
        {
            base.OnKeyUp(e);
            if (e.Key == Key.V && _pasteShortcutHandled)
            {
                _pasteShortcutHandled = false;
                e.Handled = true;
                return;
            }

            if (ViewOnly || e.Handled || e.Key == Key.None)
                return;

            // Send key release
            if (!HandleKeyEvent(false, e.Key, e.KeyModifiers))
                return;

            e.Handled = true;
        }

        private static bool IsPasteShortcut(KeyEventArgs e)
            => e.Key == Key.V && (e.KeyModifiers & (KeyModifiers.Control | KeyModifiers.Meta)) != 0;

        private static void SendClipboardTextToServer(RfbConnection connection)
        {
            _ = SendClipboardTextToServerAsync(connection).ContinueWith(
                task => connection.LoggerFactory.CreateLogger<VncView>().LogWarning(
                    task.Exception?.GetBaseException(), "Could not paste clipboard text to the VNC server."),
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }

        private static async Task SendClipboardTextToServerAsync(RfbConnection connection)
        {
            string? text = await Clipboard.Get().TryGetTextAsync();
            if (text == null)
                return;

            if (!connection.SendClipboardText(text))
            {
                connection.LoggerFactory.CreateLogger<VncView>().LogDebug("Clipboard text could not be queued because the connection is no longer available.");
                return;
            }

            // ClientCutText updates the remote clipboard. Send V as well so the remote
            // application executes the paste shortcut; the modifier was forwarded by OnKeyDown.
            if (connection.EnqueueMessage(new KeyEventMessage(true, KeySymbol.v)))
                connection.EnqueueMessage(new KeyEventMessage(false, KeySymbol.v));
        }

        /// <inheritdoc />
        // TODO: Is not called when window looses focus: https://github.com/AvaloniaUI/Avalonia/issues/1458
        protected override void OnLostFocus(RoutedEventArgs e)
        {
            base.OnLostFocus(e);
            if (ViewOnly)
                return;

            ResetKeyPresses();
        }

        private bool HandleKeyEvent(bool downFlag, Key key, KeyModifiers keyModifiers)
        {
            // Get connection
            RfbConnection? connection = Connection;
            if (connection == null)
                return false;

            // Might this key be part of a shortcut? When modifies are present, OnTextInput doesn't get called,
            // so we have to handle printable characters here now, too.
            bool includePrintable = (keyModifiers & KeyModifiers.Control) != 0;

            // Get key symbol
            KeySymbol keySymbol = KeyMapping.GetSymbolFromKey(key, includePrintable);
            if (keySymbol == KeySymbol.Null)
                return false;

            // Send key event to server
            bool queued = connection.EnqueueMessage(new KeyEventMessage(downFlag, keySymbol));

            if (downFlag && queued)
                _pressedKeys.Add(keySymbol);
            else if (!downFlag)
                _pressedKeys.Remove(keySymbol);

            return queued;
        }

        private void ResetKeyPresses()
        {
            _pasteShortcutHandled = false;

            // (Still) conneced?
            RfbConnection? connection = Connection;
            if (connection != null)
            {
                // Clear pressed keys
                foreach (KeySymbol keySymbol in _pressedKeys)
                {
                    // If the connection is already dead, don't care about clearing them.
                    if (!connection.EnqueueMessage(new KeyEventMessage(false, keySymbol)))
                        break;
                }
            }

            _pressedKeys.Clear();
        }
    }
}
