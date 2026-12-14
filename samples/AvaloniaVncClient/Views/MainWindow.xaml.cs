using System.Reactive.Disposables;
using System.Reactive.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Markup.Xaml;
using Avalonia.ReactiveUI;
using AvaloniaVncClient.ViewModels;
using AvaloniaVncClient.Views.Dialogs;
using ReactiveUI;

namespace AvaloniaVncClient.Views
{
    public class MainWindow : ReactiveWindow<MainWindowViewModel>
    {
        private Button ConnectButton => this.FindControl<Button>("ConnectButton");

        private Border TopDockPanel => this.FindControl<Border>("TopDockPanel");
        private Border BottomDockPanel => this.FindControl<Border>("BottomDockPanel");
        private Border RightDockPanel => this.FindControl<Border>("RightDockPanel");

        private bool _isFullscreen = false;

        public MainWindow()
        {
            InitializeComponent();

#if DEBUG
            this.AttachDevTools();
#endif
        }

        private void InitializeComponent()
        {
            this.WhenActivated(disposable => {
                // Bind connect button text and enabled state to the current connection lifecycle state
                ViewModel.WhenAnyValue(vm => vm.ConnectionButtonText)
                    .ObserveOn(RxApp.MainThreadScheduler)
                    .BindTo(ConnectButton, button => button.Content)
                    .DisposeWith(disposable);
                ViewModel.WhenAnyValue(vm => vm.ConnectionButtonEnabled)
                    .ObserveOn(RxApp.MainThreadScheduler)
                    .BindTo(ConnectButton, button => button.IsEnabled)
                    .DisposeWith(disposable);

                // Handle authentication requests
                ViewModel.InteractiveAuthenticationHandler.EnterPasswordInteraction.RegisterHandler(async context => {
                    string? password = await new EnterPasswordDialog().ShowDialog<string?>(this).ConfigureAwait(true);
                    context.SetOutput(password);
                }).DisposeWith(disposable);
                ViewModel.InteractiveAuthenticationHandler.EnterCredentialsInteraction.RegisterHandler(async context => {
                    (string?, string?) credentials = await new EnterCreadentialsDialog().ShowDialog<(string?, string?)>(this).ConfigureAwait(true);
                    context.SetOutput(credentials);
                }).DisposeWith(disposable);
            });

            // Register keybinding for toggleing fullscreen mode
            KeyBindings.Add(new KeyBinding {
                Gesture = new KeyGesture(Key.F10),
                Command = ReactiveCommand.Create(() => SetFullscreenMode(!_isFullscreen))
            });

            AvaloniaXamlLoader.Load(this);
        }

        private void OnEnableFullscreenButtonClicked(object? sender, RoutedEventArgs e) => SetFullscreenMode(true);

        private void SetFullscreenMode(bool fullscreen)
        {
            WindowState = fullscreen ? WindowState.FullScreen : WindowState.Normal;

            TopDockPanel.IsVisible = !fullscreen;
            BottomDockPanel.IsVisible = !fullscreen;
            RightDockPanel.IsVisible = !fullscreen;

            _isFullscreen = fullscreen;
        }
    }
}
