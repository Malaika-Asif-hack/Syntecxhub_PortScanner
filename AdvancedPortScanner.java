import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.regex.*;

public class AdvancedPortScanner {
    
    // Configuration properties
    private List<String> targets = new ArrayList<>();
    private Set<Integer> ports = new HashSet<>();
    private int timeout = 1000;
    private int threads = 100;
    private String scanType = "TCP_CONNECT";
    private boolean serviceDetection = true;
    private boolean bannerGrabbing = true;
    private boolean verbose = false;
    private boolean randomizeOrder = true;
    private int delayBetweenProbes = 0;
    private String outputFile = null;
    private boolean pingSweep = false;
    private List<String> excludedPorts = new ArrayList<>();
    private int rateLimit = 0;
    
    // Results storage
    private List<ScanResult> results = new CopyOnWriteArrayList<>();
    private AtomicInteger portsScanned = new AtomicInteger(0);
    private long scanStartTime;
    private long scanEndTime;
    
    // Service signatures
    private static final Map<Integer, String> COMMON_SERVICES = new HashMap<>();
    
    static {
        COMMON_SERVICES.put(20, "FTP-data");
        COMMON_SERVICES.put(21, "FTP");
        COMMON_SERVICES.put(22, "SSH");
        COMMON_SERVICES.put(23, "Telnet");
        COMMON_SERVICES.put(25, "SMTP");
        COMMON_SERVICES.put(53, "DNS");
        COMMON_SERVICES.put(80, "HTTP");
        COMMON_SERVICES.put(110, "POP3");
        COMMON_SERVICES.put(111, "RPCbind");
        COMMON_SERVICES.put(135, "MSRPC");
        COMMON_SERVICES.put(139, "NetBIOS-SSN");
        COMMON_SERVICES.put(143, "IMAP");
        COMMON_SERVICES.put(443, "HTTPS");
        COMMON_SERVICES.put(445, "Microsoft-DS");
        COMMON_SERVICES.put(993, "IMAPS");
        COMMON_SERVICES.put(995, "POP3S");
        COMMON_SERVICES.put(1433, "MSSQL");
        COMMON_SERVICES.put(3306, "MySQL");
        COMMON_SERVICES.put(3389, "RDP");
        COMMON_SERVICES.put(5432, "PostgreSQL");
        COMMON_SERVICES.put(5900, "VNC");
        COMMON_SERVICES.put(6379, "Redis");
        COMMON_SERVICES.put(8080, "HTTP-Alt");
        COMMON_SERVICES.put(27017, "MongoDB");
    }
    
    // Scan Result Class
    static class ScanResult {
        private String target;
        private int port;
        private String state;
        private String service;
        private String version;
        private String banner;
        private LocalDateTime timestamp;
        
        public ScanResult(String target, int port, String state) {
            this.target = target;
            this.port = port;
            this.state = state;
            this.timestamp = LocalDateTime.now();
        }
        
        public String getTarget() { return target; }
        public int getPort() { return port; }
        public String getState() { return state; }
        public void setState(String state) { this.state = state; }
        public String getService() { return service; }
        public void setService(String service) { this.service = service; }
        public String getVersion() { return version; }
        public void setVersion(String version) { this.version = version; }
        public String getBanner() { return banner; }
        public void setBanner(String banner) { this.banner = banner; }
        public LocalDateTime getTimestamp() { return timestamp; }
        
        @Override
        public String toString() {
            return String.format("%s:%d - %s [%s]", 
                target, port, state, 
                service != null ? service : "unknown");
        }
    }
    
    // Set target
    public void setTarget(String targetSpec) throws UnknownHostException {
        if (targetSpec.contains(",")) {
            String[] parts = targetSpec.split(",");
            for (String part : parts) {
                targets.add(resolveHostname(part.trim()));
            }
        } else if (targetSpec.contains("-")) {
            targets.addAll(expandIPRange(targetSpec));
        } else {
            targets.add(resolveHostname(targetSpec));
        }
    }
    
    // Expand IP range
    private List<String> expandIPRange(String range) {
        List<String> ips = new ArrayList<>();
        String[] parts = range.split("-");
        String startIP = parts[0];
        String endIP = parts[1];
        
        String[] startParts = startIP.split("\\.");
        String[] endParts = endIP.split("\\.");
        
        int startLast = Integer.parseInt(startParts[3]);
        int endLast = Integer.parseInt(endParts[3]);
        String baseIP = startParts[0] + "." + startParts[1] + "." + startParts[2] + ".";
        
        for (int i = startLast; i <= endLast; i++) {
            ips.add(baseIP + i);
        }
        return ips;
    }
    
    // Resolve hostname
    private String resolveHostname(String hostname) throws UnknownHostException {
        try {
            InetAddress address = InetAddress.getByName(hostname);
            return address.getHostAddress();
        } catch (UnknownHostException e) {
            System.err.println("Cannot resolve: " + hostname);
            return hostname;
        }
    }
    
    // Set ports
    public void setPorts(String portSpec) {
        ports.clear();
        String[] parts = portSpec.split(",");
        
        for (String part : parts) {
            if (part.contains("-")) {
                String[] range = part.split("-");
                int start = Integer.parseInt(range[0]);
                int end = Integer.parseInt(range[1]);
                for (int p = start; p <= end; p++) {
                    if (!isExcluded(p)) {
                        ports.add(p);
                    }
                }
            } else if (part.equalsIgnoreCase("common")) {
                addCommonPorts();
            } else {
                int port = Integer.parseInt(part);
                if (!isExcluded(port)) {
                    ports.add(port);
                }
            }
        }
        
        if (ports.isEmpty()) {
            addCommonPorts();
        }
    }
    
    // Add common ports
    private void addCommonPorts() {
        int[] common = {21, 22, 23, 25, 53, 80, 110, 443, 3306, 3389, 5432, 5900, 8080};
        for (int port : common) {
            if (!isExcluded(port)) {
                ports.add(port);
            }
        }
    }
    
    // Check excluded ports
    private boolean isExcluded(int port) {
        for (String excl : excludedPorts) {
            if (excl.contains("-")) {
                String[] range = excl.split("-");
                int start = Integer.parseInt(range[0]);
                int end = Integer.parseInt(range[1]);
                if (port >= start && port <= end) return true;
            } else if (Integer.parseInt(excl) == port) {
                return true;
            }
        }
        return false;
    }
    
    // Set excluded ports
    public void setExcludedPorts(String portSpec) {
        String[] parts = portSpec.split(",");
        for (String part : parts) {
            excludedPorts.add(part);
        }
    }
    
    // Main scan method
    public void scan() throws InterruptedException {
        scanStartTime = System.currentTimeMillis();
        
        System.out.println("\n=========================================");
        System.out.println("     ADVANCED PORT SCANNER v3.0");
        System.out.println("=========================================");
        System.out.println();
        System.out.println("Target(s): " + targets);
        System.out.println("Ports to scan: " + ports.size());
        System.out.println("Threads: " + threads);
        System.out.println("Timeout: " + timeout + "ms");
        System.out.println("Service detection: " + (serviceDetection ? "ON" : "OFF"));
        System.out.println("=========================================\n");
        
        if (pingSweep) {
            performPingSweep();
        }
        
        List<Integer> portList = new ArrayList<>(ports);
        if (randomizeOrder) {
            Collections.shuffle(portList);
        }
        
        final int totalScans = portList.size() * targets.size();
        final AtomicInteger completed = new AtomicInteger(0);
        
        ExecutorService executor = Executors.newFixedThreadPool(threads);
        List<Future<?>> futures = new ArrayList<>();
        
        System.out.println("Scanning in progress...\n");
        
        for (String targetHost : targets) {
            if (pingSweep && !isHostAlive(targetHost)) {
                if (verbose) System.out.println("Skipping " + targetHost + " (not alive)");
                continue;
            }
            
            for (int port : portList) {
                futures.add(executor.submit(() -> {
                    scanPort(targetHost, port);
                    int done = completed.incrementAndGet();
                    
                    if (done % 50 == 0 || done == totalScans) {
                        int percent = (done * 100) / totalScans;
                        System.out.printf("\rProgress: %d%% (%d/%d) - Open ports: %d",
                            percent, done, totalScans, 
                            results.stream().filter(r -> "open".equals(r.state)).count());
                    }
                    
                    if (delayBetweenProbes > 0) {
                        try { Thread.sleep(delayBetweenProbes); } 
                        catch (InterruptedException e) { Thread.currentThread().interrupt(); }
                    }
                }));
            }
        }
        
        for (Future<?> future : futures) {
            try {
                future.get();
            } catch (Exception e) {
                if (verbose) e.printStackTrace();
            }
        }
        
        executor.shutdown();
        executor.awaitTermination(1, TimeUnit.MINUTES);
        
        scanEndTime = System.currentTimeMillis();
        System.out.println("\n");
        try {
            generateReport();
        } catch (IOException e) {
            System.err.println("Error generating report: " + e.getMessage());
        }
    }
    
    // Scan a single port
    private void scanPort(String target, int port) {
        portsScanned.incrementAndGet();
        
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(target, port), timeout);
            
            ScanResult result = new ScanResult(target, port, "open");
            
            if (serviceDetection) {
                String service = COMMON_SERVICES.get(port);
                result.setService(service != null ? service : "unknown");
            }
            
            if (bannerGrabbing) {
                grabBanner(socket, result);
            }
            
            results.add(result);
            
            if (verbose) {
                System.out.println("\n+ " + result);
            } else {
                System.out.printf("\r+ Found open port: %s:%d%s%n", 
                    target, port,
                    result.getService() != null ? " [" + result.getService() + "]" : "");
            }
            
        } catch (SocketTimeoutException e) {
            if (verbose) {
                System.out.println("\nTimeout: " + target + ":" + port);
            }
        } catch (ConnectException e) {
            // Port closed - ignore
        } catch (Exception e) {
            if (verbose) {
                System.out.println("\nError: " + target + ":" + port + " - " + e.getMessage());
            }
        }
    }
    
    // Grab banner
    private void grabBanner(Socket socket, ScanResult result) {
        try {
            socket.setSoTimeout(2000);
            BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream()));
            
            StringBuilder banner = new StringBuilder();
            char[] buffer = new char[1024];
            int read;
            
            long startTime = System.currentTimeMillis();
            while (System.currentTimeMillis() - startTime < 2000) {
                if (reader.ready()) {
                    read = reader.read(buffer);
                    if (read > 0) {
                        banner.append(buffer, 0, read);
                        if (banner.length() > 200) break;
                    }
                } else {
                    Thread.sleep(50);
                }
            }
            
            String bannerStr = banner.toString().trim();
            if (!bannerStr.isEmpty()) {
                result.setBanner(bannerStr.substring(0, Math.min(200, bannerStr.length())));
                extractVersion(result, bannerStr);
            }
        } catch (Exception e) {
            // No banner available
        }
    }
    
    // Extract version
    private void extractVersion(ScanResult result, String banner) {
        Pattern pattern = Pattern.compile("\\d+\\.\\d+(\\.\\d+)?");
        Matcher matcher = pattern.matcher(banner);
        if (matcher.find()) {
            result.setVersion(matcher.group());
        }
    }
    
    // Ping sweep
    private void performPingSweep() {
        System.out.println("Performing ping sweep...");
        List<String> aliveHosts = new ArrayList<>();
        
        for (String host : targets) {
            if (isHostAlive(host)) {
                aliveHosts.add(host);
                System.out.println("  + " + host + " is alive");
            } else {
                System.out.println("  - " + host + " is not responding");
            }
        }
        
        targets = aliveHosts;
        System.out.println("Found " + targets.size() + " alive hosts\n");
    }
    
    // Check if host is alive
    private boolean isHostAlive(String host) {
        try {
            InetAddress address = InetAddress.getByName(host);
            return address.isReachable(timeout);
        } catch (Exception e) {
            return false;
        }
    }
    
    // Generate report
    private void generateReport() throws IOException {
        long duration = scanEndTime - scanStartTime;
        
        System.out.println("=========================================");
        System.out.println("           SCAN COMPLETE");
        System.out.println("=========================================");
        System.out.println();
        System.out.println("Scan Statistics:");
        System.out.println("  - Duration: " + duration + " ms (" + (duration/1000) + " seconds)");
        System.out.println("  - Targets scanned: " + targets.size());
        System.out.println("  - Ports scanned: " + portsScanned.get());
        System.out.println("  - Open ports found: " + results.stream().filter(r -> "open".equals(r.state)).count());
        System.out.println();
        
        List<ScanResult> openPorts = new ArrayList<>();
        for (ScanResult result : results) {
            if ("open".equals(result.state)) {
                openPorts.add(result);
            }
        }
        
        if (!openPorts.isEmpty()) {
            System.out.println("OPEN PORTS:");
            System.out.println("---------------------------------------------");
            
            Map<String, List<ScanResult>> byTarget = new HashMap<>();
            for (ScanResult result : openPorts) {
                byTarget.computeIfAbsent(result.getTarget(), k -> new ArrayList<>()).add(result);
            }
            
            for (Map.Entry<String, List<ScanResult>> entry : byTarget.entrySet()) {
                System.out.println("\nTarget: " + entry.getKey());
                System.out.println("   Port  | Service      | Version");
                System.out.println("   ------+--------------+---------");
                
                for (ScanResult result : entry.getValue()) {
                    System.out.printf("   %5d | %-12s | %s%n",
                        result.getPort(),
                        result.getService() != null ? result.getService() : "unknown",
                        result.getVersion() != null ? result.getVersion() : "-");
                    
                    if (result.getBanner() != null && verbose) {
                        System.out.println("         Banner: " + result.getBanner());
                    }
                }
            }
            System.out.println();
        } else {
            System.out.println("No open ports found.\n");
        }
        
        if (outputFile != null) {
            saveToFile(openPorts);
        }
    }
    
    // Save to file
    private void saveToFile(List<ScanResult> openPorts) throws IOException {
        try (PrintWriter writer = new PrintWriter(new FileWriter(outputFile))) {
            writer.println("PORT SCAN RESULTS");
            writer.println("=================");
            writer.println("Date: " + LocalDateTime.now());
            writer.println("Targets: " + targets);
            writer.println("Open ports found: " + openPorts.size());
            writer.println();
            
            for (ScanResult result : openPorts) {
                writer.printf("%s:%d - %s", result.getTarget(), result.getPort(), result.getState());
                if (result.getService() != null) writer.printf(" [%s]", result.getService());
                if (result.getVersion() != null) writer.printf(" %s", result.getVersion());
                writer.println();
                if (result.getBanner() != null) writer.println("  Banner: " + result.getBanner());
            }
            
            System.out.println("Results saved to: " + outputFile);
        }
    }
    
    // Main method
    public static void main(String[] args) {
        AdvancedPortScanner scanner = new AdvancedPortScanner();
        
        if (args.length == 0) {
            showHelp();
            return;
        }
        
        try {
            for (int i = 0; i < args.length; i++) {
                switch (args[i].toLowerCase()) {
                    case "-t": case "--target":
                        scanner.setTarget(args[++i]);
                        break;
                    case "-p": case "--ports":
                        scanner.setPorts(args[++i]);
                        break;
                    case "--threads":
                        scanner.threads = Integer.parseInt(args[++i]);
                        break;
                    case "--timeout":
                        scanner.timeout = Integer.parseInt(args[++i]);
                        break;
                    case "-v": case "--verbose":
                        scanner.verbose = true;
                        break;
                    case "--no-service":
                        scanner.serviceDetection = false;
                        break;
                    case "--no-banner":
                        scanner.bannerGrabbing = false;
                        break;
                    case "--delay":
                        scanner.delayBetweenProbes = Integer.parseInt(args[++i]);
                        break;
                    case "--output":
                        scanner.outputFile = args[++i];
                        break;
                    case "--ping-sweep":
                        scanner.pingSweep = true;
                        break;
                    case "--exclude":
                        scanner.setExcludedPorts(args[++i]);
                        break;
                    case "-h": case "--help":
                        showHelp();
                        return;
                    default:
                        System.err.println("Unknown option: " + args[i]);
                        showHelp();
                        return;
                }
            }
            
            if (scanner.targets.isEmpty()) {
                System.err.println("Error: No target specified. Use -t <target>");
                showHelp();
                return;
            }
            
            if (scanner.ports.isEmpty()) {
                scanner.setPorts("common");
            }
            
            scanner.scan();
            
        } catch (Exception e) {
            System.err.println("Error: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    // Help display
    private static void showHelp() {
        System.out.println("\n=========================================");
        System.out.println("         ADVANCED PORT SCANNER v3.0");
        System.out.println("         NO EXTERNAL LIBRARIES NEEDED!");
        System.out.println("=========================================");
        System.out.println("\nUsage: java AdvancedPortScanner [options]");
        System.out.println("\nRequired:");
        System.out.println("  -t, --target <target>    IP, hostname, or range (192.168.1.1-100)");
        System.out.println("  -p, --ports <ports>      Ports: 80,443, 1-1000, or 'common'");
        System.out.println("\nOptional:");
        System.out.println("  --threads <num>          Number of threads (default: 100)");
        System.out.println("  --timeout <ms>           Connection timeout (default: 1000)");
        System.out.println("  --delay <ms>             Delay between probes (stealth)");
        System.out.println("  --output <file>          Save results to file");
        System.out.println("  --exclude <ports>        Exclude ports (22,3389, 5900-6000)");
        System.out.println("  --ping-sweep             Check if hosts are alive first");
        System.out.println("  -v, --verbose            Show detailed output");
        System.out.println("  --no-service             Disable service detection");
        System.out.println("  --no-banner              Disable banner grabbing");
        System.out.println("  -h, --help               Show this help");
        System.out.println("\nExamples:");
        System.out.println("  java AdvancedPortScanner -t localhost -p common");
        System.out.println("  java AdvancedPortScanner -t 127.0.0.1 -p 80,443,22 -v");
        System.out.println("  java AdvancedPortScanner -t google.com -p 1-100 --threads 200");
        System.out.println("  java AdvancedPortScanner -t scanme.nmap.org -p 1-1000 --output results.txt");
    }
}