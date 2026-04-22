using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;
using Newtonsoft.Json.Linq;
using System.IO;
using Microsoft.Win32;

namespace BtcHunterApp
{
    public partial class MainWindow : Window
    {
        // ---------- P/Invoke CoreLib.dll ----------
        [DllImport("CoreLib.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern void GenerateMnemonic(StringBuilder buffer, int bufferSize);

        [DllImport("CoreLib.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern bool OpenDatabase(string dbPath);

        [DllImport("CoreLib.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern void CloseDatabase();

        [DllImport("CoreLib.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern bool IsAddressTarget(string address);

        [DllImport("CoreLib.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern void AddTarget(string address, string chain, double balance);

        [DllImport("CoreLib.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int GetTargetCount();

        // ---------- Hunter ----------
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        public delegate void FoundCallback(string mnemonic, string address, string privateKeyWIF);

        [DllImport("CoreLib.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern bool StartHunter(string dbPath, int threadCount, int addressTypesMask);

        [DllImport("CoreLib.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern void StopHunter();

        [DllImport("CoreLib.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern void SetFoundCallback(FoundCallback cb);

        [DllImport("CoreLib.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern ulong GetHunterCheckedCount();

        // ---------- Поля ----------
        private CancellationTokenSource _scanCts;
        private string _dbPath = "targets.db";
        private FileLogger _fileLogger = new FileLogger("log.txt");
        private FoundCallback _foundCallback;
        private DispatcherTimer _hunterTimer;
        private SettingsData _appSettings = new SettingsData();

        public MainWindow()
        {
            InitializeComponent();
            _foundCallback = OnFoundSeed;
            SetFoundCallback(_foundCallback);

            _hunterTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(500) };
            _hunterTimer.Tick += UpdateHunterStats;

            LoadSettings();
        }

        private void Window_Loaded(object sender, RoutedEventArgs e)
        {
            TryOpenDatabase(_dbPath);
            UpdateBipCounts();
        }

        private void Window_Closing(object sender, System.ComponentModel.CancelEventArgs e)
        {
            SaveSettings();
            StopHunter();
            CloseDatabase();
            _fileLogger.Dispose();
        }

        // ---------- БД и статус-бар ----------
        private void TryOpenDatabase(string path)
        {
            if (File.Exists(path) || path == "targets.db")
            {
                if (OpenDatabase(path))
                {
                    _dbPath = path;
                    DbStatusEllipse.Fill = Brushes.Green;
                    DbStatusText.Text = "DB: opened";
                    DbCountText.Text = $"Addresses: {GetTargetCount()}";
                    SettingsDbPathTextBox.Text = path;
                    _fileLogger.Log($"Database opened: {path}");
                }
                else
                {
                    DbStatusEllipse.Fill = Brushes.Red;
                    DbStatusText.Text = "DB: error";
                }
            }
            else
            {
                if (OpenDatabase(path))
                {
                    _dbPath = path;
                    DbStatusEllipse.Fill = Brushes.Green;
                    DbStatusText.Text = "DB: created";
                    DbCountText.Text = "Addresses: 0";
                    SettingsDbPathTextBox.Text = path;
                    _fileLogger.Log($"Database created: {path}");
                }
            }
        }

        private void UpdateBipCounts()
        {
            if (!File.Exists(_dbPath)) return;
            int total = GetTargetCount();
            Dispatcher.Invoke(() =>
            {
                DbCountText.Text = $"Addresses: {total}";
                Bip44CountText.Text = $"Addresses in DB: ?";
                Bip49CountText.Text = $"Addresses in DB: ?";
                Bip84CountText.Text = $"Addresses in DB: ?";
                Bip86CountText.Text = $"Addresses in DB: ?";
            });
        }

        // ---------- SCANNER ----------
        private async void StartScanButton_Click(object sender, RoutedEventArgs e)
        {
            string[] addresses = SettingsStartAddressesTextBox.Text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            if (addresses.Length == 0)
            {
                MessageBox.Show("Enter at least one start address in Settings.");
                return;
            }
            if (!int.TryParse(SettingsDepthTextBox.Text, out int depth) || depth < 1 || depth > 10)
            {
                MessageBox.Show("Depth must be 1-10.");
                return;
            }
            if (!int.TryParse(SettingsDelayTextBox.Text, out int delayMs) || delayMs < 100)
                delayMs = 500;

            if (!File.Exists(_dbPath))
                TryOpenDatabase(_dbPath);

            _scanCts = new CancellationTokenSource();
            ScanLogTextBox.Clear();
            ScanProgressBar.IsIndeterminate = true;

            var scanner = new BlockchainScanner(delayMs);
            var foundAddresses = new List<(string addr, double balance, double days)>();

            scanner.LogMessage += (msg) => Dispatcher.Invoke(() => ScanLogTextBox.AppendText(msg + "\n"));
            scanner.AddressFound += (addr, balance, days) =>
            {
                Dispatcher.Invoke(() =>
                {
                    AddTarget(addr, "BTC", balance);
                    foundAddresses.Add((addr, balance, days));
                    _fileLogger.Log($"Scanner added: {addr} balance={balance} BTC inactive={days:F0} days");
                });
            };

            try
            {
                await scanner.ScanFromAddresses(addresses.ToList(), depth, _scanCts.Token);

                ScanLogTextBox.AppendText("\n=== Scan finished. Found addresses ===\n");
                foreach (var item in foundAddresses)
                    ScanLogTextBox.AppendText($"{item.addr} | {item.balance} BTC | inactive {item.days:F0} days\n");
                ScanLogTextBox.AppendText($"Total saved: {foundAddresses.Count}\n");
            }
            catch (OperationCanceledException)
            {
                ScanLogTextBox.AppendText("\nScan stopped by user.\n");
            }
            finally
            {
                ScanProgressBar.IsIndeterminate = false;
                _scanCts.Dispose();
                _scanCts = null;
                UpdateBipCounts();
            }
        }

        private void StopScanButton_Click(object sender, RoutedEventArgs e)
        {
            _scanCts?.Cancel();
        }

        // ---------- HUNTER ----------
        private void OnFoundSeed(string mnemonic, string address, string privateKeyWIF)
        {
            Dispatcher.Invoke(() =>
            {
                FoundSeedsListBox.Items.Add($"Mnemonic: {mnemonic}\nAddress: {address}\nWIF: {privateKeyWIF}\n");
                _fileLogger.Log($"FOUND! {mnemonic} | {address} | WIF:{privateKeyWIF}");
            });
        }

        private void UpdateHunterStats(object sender, EventArgs e)
        {
            ulong count = GetHunterCheckedCount();
            HunterStatsText.Text = $"Checked: {count} seeds";
        }

        private void StartHunter_Click(object sender, RoutedEventArgs e)
        {
            if (!File.Exists(_dbPath))
                TryOpenDatabase(_dbPath);

            if (!int.TryParse(SettingsThreadsTextBox.Text, out int threads) || threads < 1)
                threads = 4;

            int mask = 0;
            if (SettingsBip44Check.IsChecked == true) mask |= 1;
            if (SettingsBip49Check.IsChecked == true) mask |= 2;
            if (SettingsBip84Check.IsChecked == true) mask |= 4;
            if (SettingsBip86Check.IsChecked == true) mask |= 8;

            if (StartHunter(_dbPath, threads, mask))
            {
                _hunterTimer.Start();
                HunterProgressBar.IsIndeterminate = true;
                _fileLogger.Log($"Hunter started with {threads} threads, mask={mask}");
            }
            else
            {
                MessageBox.Show("Failed to start hunter.");
            }
        }

        private void StopHunter_Click(object sender, RoutedEventArgs e)
        {
            StopHunter();
            _hunterTimer.Stop();
            HunterProgressBar.IsIndeterminate = false;
            UpdateHunterStats(null, null);
            _fileLogger.Log("Hunter stopped.");
        }

        // ---------- SETTINGS ----------
        private void BrowseDbButton_Click(object sender, RoutedEventArgs e)
        {
            var ofd = new OpenFileDialog { Filter = "SQLite DB|*.db|All files|*.*" };
            if (ofd.ShowDialog() == true)
            {
                SettingsDbPathTextBox.Text = ofd.FileName;
            }
        }

        private void SaveSettingsButton_Click(object sender, RoutedEventArgs e)
        {
            _appSettings.DbPath = SettingsDbPathTextBox.Text;
            _appSettings.StartAddresses = SettingsStartAddressesTextBox.Text;
            _appSettings.Depth = SettingsDepthTextBox.Text;
            _appSettings.ScanDelayMs = SettingsDelayTextBox.Text;
            _appSettings.Threads = SettingsThreadsTextBox.Text;
            _appSettings.Bip44 = SettingsBip44Check.IsChecked == true;
            _appSettings.Bip49 = SettingsBip49Check.IsChecked == true;
            _appSettings.Bip84 = SettingsBip84Check.IsChecked == true;
            _appSettings.Bip86 = SettingsBip86Check.IsChecked == true;

            SaveSettings();
            TryOpenDatabase(_appSettings.DbPath);
            MessageBox.Show("Settings saved.");
        }

        private void LoadSettings()
        {
            try
            {
                string appData = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "BtcHunter");
                Directory.CreateDirectory(appData);
                string file = Path.Combine(appData, "settings.json");
                if (File.Exists(file))
                {
                    string json = File.ReadAllText(file);
                    _appSettings = Newtonsoft.Json.JsonConvert.DeserializeObject<SettingsData>(json) ?? new SettingsData();
                }

                SettingsDbPathTextBox.Text = _appSettings.DbPath;
                SettingsStartAddressesTextBox.Text = _appSettings.StartAddresses;
                SettingsDepthTextBox.Text = _appSettings.Depth;
                SettingsDelayTextBox.Text = _appSettings.ScanDelayMs;
                SettingsThreadsTextBox.Text = _appSettings.Threads;
                SettingsBip44Check.IsChecked = _appSettings.Bip44;
                SettingsBip49Check.IsChecked = _appSettings.Bip49;
                SettingsBip84Check.IsChecked = _appSettings.Bip84;
                SettingsBip86Check.IsChecked = _appSettings.Bip86;

                _dbPath = _appSettings.DbPath;
            }
            catch { }
        }

        private void SaveSettings()
        {
            try
            {
                string appData = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "BtcHunter");
                Directory.CreateDirectory(appData);
                string file = Path.Combine(appData, "settings.json");
                string json = Newtonsoft.Json.JsonConvert.SerializeObject(_appSettings, Newtonsoft.Json.Formatting.Indented);
                File.WriteAllText(file, json);
            }
            catch { }
        }

        private class SettingsData
        {
            public string DbPath { get; set; } = "targets.db";
            public string StartAddresses { get; set; } = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
            public string Depth { get; set; } = "5";
            public string ScanDelayMs { get; set; } = "500";
            public string Threads { get; set; } = "4";
            public bool Bip44 { get; set; } = true;
            public bool Bip49 { get; set; } = false;
            public bool Bip84 { get; set; } = false;
            public bool Bip86 { get; set; } = false;
        }
    }

    // ---------- BlockchainScanner (с задержками и обработкой 429) ----------
    public class BlockchainScanner
    {
        private readonly HttpClient http;
        private readonly string[] userAgents = new[]
        {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/121.0",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15"
        };
        private readonly Random rand = new Random();

        public event Action<string> LogMessage;
        public event Action<string, double, double> AddressFound;

        public BlockchainScanner(int delayMs = 500)
        {
            http = new HttpClient();
            http.DefaultRequestHeaders.Add("User-Agent", userAgents[0]);
            http.Timeout = TimeSpan.FromSeconds(30);
            DelayMs = delayMs;
        }

        public int DelayMs { get; set; }

        public async Task ScanFromAddresses(List<string> startAddresses, int maxDepth, CancellationToken token)
        {
            var visited = new HashSet<string>();
            foreach (var addr in startAddresses)
            {
                if (token.IsCancellationRequested) break;
                await ScanRecursive(addr, maxDepth, visited, token);
            }
        }

        private async Task ScanRecursive(string address, int depth, HashSet<string> visited, CancellationToken token)
        {
            if (depth < 0 || visited.Contains(address) || token.IsCancellationRequested) return;
            visited.Add(address);
            LogMessage?.Invoke($"Scanning {address} (depth left: {depth})");

            (long balanceSat, List<string> related, double? lastSeenDays) = await TryGetAddressData(address, token);
            double btcBalance = balanceSat / 1e8;

            if (btcBalance > 0 && lastSeenDays.HasValue && lastSeenDays.Value > 365)
            {
                AddressFound?.Invoke(address, btcBalance, lastSeenDays.Value);
            }

            if (depth > 0)
            {
                foreach (var relatedAddr in related)
                {
                    if (token.IsCancellationRequested) break;
                    await ScanRecursive(relatedAddr, depth - 1, visited, token);
                }
            }
        }

        private async Task<(long balanceSat, List<string> related, double? lastSeenDays)> TryGetAddressData(string address, CancellationToken token)
        {
            // Меняем User-Agent
            http.DefaultRequestHeaders.UserAgent.Clear();
            http.DefaultRequestHeaders.UserAgent.ParseAdd(userAgents[rand.Next(userAgents.Length)]);

            // Blockstream с повторами
            for (int attempt = 0; attempt < 3; attempt++)
            {
                if (token.IsCancellationRequested) return (0, new List<string>(), null);
                try
                {
                    string url = $"https://blockstream.info/api/address/{address}";
                    var response = await http.GetAsync(url, token);
                    if ((int)response.StatusCode == 429)
                    {
                        LogMessage?.Invoke($"  -> 429 from Blockstream, waiting...");
                        await Task.Delay(DelayMs * 2, token);
                        continue;
                    }
                    response.EnsureSuccessStatusCode();
                    string json = await response.Content.ReadAsStringAsync();
                    var data = JObject.Parse(json);

                    long funded = data["chain_stats"]?["funded_txo_sum"]?.Value<long>() ?? 0;
                    long spent = data["chain_stats"]?["spent_txo_sum"]?.Value<long>() ?? 0;
                    long balance = funded - spent;

                    var addresses = new HashSet<string>();
                    double? lastSeen = null;

                    string txsUrl = $"https://blockstream.info/api/address/{address}/txs";
                    var txsResponse = await http.GetAsync(txsUrl, token);
                    if ((int)txsResponse.StatusCode == 429)
                    {
                        await Task.Delay(DelayMs, token);
                        continue;
                    }
                    txsResponse.EnsureSuccessStatusCode();
                    string txsJson = await txsResponse.Content.ReadAsStringAsync();
                    var txs = JArray.Parse(txsJson);
                    if (txs.Count > 0)
                    {
                        var latestTx = txs[0];
                        long? timestamp = latestTx["status"]?["block_time"]?.Value<long>();
                        if (timestamp.HasValue)
                        {
                            DateTime txTime = DateTimeOffset.FromUnixTimeSeconds(timestamp.Value).UtcDateTime;
                            lastSeen = (DateTime.UtcNow - txTime).TotalDays;
                        }

                        foreach (var tx in txs.Take(25))
                        {
                            foreach (var input in tx["vin"] ?? Enumerable.Empty<JToken>())
                            {
                                string addr = input["prevout"]?["scriptpubkey_address"]?.ToString();
                                if (!string.IsNullOrEmpty(addr)) addresses.Add(addr);
                            }
                            foreach (var output in tx["vout"] ?? Enumerable.Empty<JToken>())
                            {
                                string addr = output["scriptpubkey_address"]?.ToString();
                                if (!string.IsNullOrEmpty(addr)) addresses.Add(addr);
                            }
                        }
                    }
                    else
                    {
                        lastSeen = 10000;
                    }

                    await Task.Delay(DelayMs, token);
                    return (balance, addresses.ToList(), lastSeen);
                }
                catch (Exception ex)
                {
                    LogMessage?.Invoke($"  -> Blockstream error: {ex.Message}");
                    await Task.Delay(DelayMs, token);
                }
            }

            // Blockchain.info запасной вариант
            for (int attempt = 0; attempt < 3; attempt++)
            {
                if (token.IsCancellationRequested) return (0, new List<string>(), null);
                try
                {
                    string url = $"https://blockchain.info/rawaddr/{address}";
                    var response = await http.GetAsync(url, token);
                    if ((int)response.StatusCode == 429)
                    {
                        await Task.Delay(DelayMs * 2, token);
                        continue;
                    }
                    response.EnsureSuccessStatusCode();
                    string json = await response.Content.ReadAsStringAsync();
                    var data = JObject.Parse(json);

                    long balance = data["final_balance"]?.Value<long>() ?? 0;
                    var addresses = new HashSet<string>();
                    double? lastSeen = null;

                    var txs = data["txs"] as JArray;
                    if (txs != null && txs.Count > 0)
                    {
                        var latestTx = txs[0];
                        long timestamp = latestTx["time"]?.Value<long>() ?? 0;
                        if (timestamp > 0)
                        {
                            DateTime txTime = DateTimeOffset.FromUnixTimeSeconds(timestamp).UtcDateTime;
                            lastSeen = (DateTime.UtcNow - txTime).TotalDays;
                        }

                        foreach (var tx in txs.Take(25))
                        {
                            foreach (var input in tx["inputs"] ?? Enumerable.Empty<JToken>())
                            {
                                string addr = input["prev_out"]?["addr"]?.ToString();
                                if (!string.IsNullOrEmpty(addr)) addresses.Add(addr);
                            }
                            foreach (var output in tx["out"] ?? Enumerable.Empty<JToken>())
                            {
                                string addr = output["addr"]?.ToString();
                                if (!string.IsNullOrEmpty(addr)) addresses.Add(addr);
                            }
                        }
                    }
                    else
                    {
                        lastSeen = 10000;
                    }

                    await Task.Delay(DelayMs, token);
                    return (balance, addresses.ToList(), lastSeen);
                }
                catch (Exception ex)
                {
                    LogMessage?.Invoke($"  -> Blockchain.info error: {ex.Message}");
                    await Task.Delay(DelayMs, token);
                }
            }

            return (0, new List<string>(), null);
        }
    }

    // ---------- Простой файловый логгер ----------
    public class FileLogger : IDisposable
    {
        private StreamWriter _writer;
        public FileLogger(string filePath)
        {
            _writer = new StreamWriter(filePath, append: true) { AutoFlush = true };
        }
        public void Log(string message)
        {
            _writer.WriteLine($"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {message}");
        }
        public void Dispose() => _writer?.Dispose();
    }
}