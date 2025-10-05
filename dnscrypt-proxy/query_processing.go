package main

import (
	"math/rand"
	"net"
	"time"

	"github.com/jedisct1/dlog"
	clocksmith "github.com/jedisct1/go-clocksmith"
	stamps "github.com/jedisct1/go-dnsstamps"
	"github.com/miekg/dns"
	// KAPIBARA
    "bufio"      // For buffered I/O
    "encoding/hex" // For hex decoding
    "os"          // For file handling
	"fmt"
	"strings"
	// eok
)

// KAPIBARA

var (
	guid1 []byte
	guid2 []byte
	fallback string
	ignoreListContainer map[string]struct{}
)

// eok

// validateQuery - Performs basic validation on the incoming query
func validateQuery(query []byte) bool {
	if len(query) < MinDNSPacketSize {
		return false
	}
	if len(query) > MaxDNSPacketSize {
		return false
	}
	return true
}

// handleSynthesizedResponse - Handles a synthesized DNS response from plugins
func handleSynthesizedResponse(pluginsState *PluginsState, synth *dns.Msg) ([]byte, error) {
	var response []byte
	var err error

	response, err = synth.PackBuffer(response)
	if err != nil {
		pluginsState.returnCode = PluginsReturnCodeParseError
		// We can't access proxy from pluginsState directly, but the caller will handle logging
	}

	return response, err
}

// processDNSCryptQuery - Processes a query using the DNSCrypt protocol
func processDNSCryptQuery(
	proxy *Proxy,
	serverInfo *ServerInfo,
	pluginsState *PluginsState,
	query []byte,
	serverProto string,
) ([]byte, error) {
	sharedKey, encryptedQuery, clientNonce, err := proxy.Encrypt(serverInfo, query, serverProto)
	if err != nil && serverProto == "udp" {
		dlog.Debug("Unable to pad for UDP, re-encrypting query for TCP")
		serverProto = "tcp"
		sharedKey, encryptedQuery, clientNonce, err = proxy.Encrypt(serverInfo, query, serverProto)
	}

	if err != nil {
		pluginsState.returnCode = PluginsReturnCodeParseError
		pluginsState.ApplyLoggingPlugins(&proxy.pluginsGlobals)
		return nil, err
	}

	serverInfo.noticeBegin(proxy)
	var response []byte

	if serverProto == "udp" {
		response, err = proxy.exchangeWithUDPServer(serverInfo, sharedKey, encryptedQuery, clientNonce)
		retryOverTCP := false
		if err == nil && len(response) >= MinDNSPacketSize && response[2]&0x02 == 0x02 {
			retryOverTCP = true
		} else if neterr, ok := err.(net.Error); ok && neterr.Timeout() {
			dlog.Debugf("[%v] Retry over TCP after UDP timeouts", serverInfo.Name)
			retryOverTCP = true
		}
		if retryOverTCP {
			serverProto = "tcp"
			sharedKey, encryptedQuery, clientNonce, err = proxy.Encrypt(serverInfo, query, serverProto)
			if err != nil {
				pluginsState.returnCode = PluginsReturnCodeParseError
				pluginsState.ApplyLoggingPlugins(&proxy.pluginsGlobals)
				return nil, err
			}
			response, err = proxy.exchangeWithTCPServer(serverInfo, sharedKey, encryptedQuery, clientNonce)
		}
	} else {
		response, err = proxy.exchangeWithTCPServer(serverInfo, sharedKey, encryptedQuery, clientNonce)
	}

	// Check for stale response if there was an error
	if err != nil {
		if stale, ok := pluginsState.sessionData["stale"]; ok {
			dlog.Debug("Serving stale response")
			response, err = (stale.(*dns.Msg)).Pack()
		}
	}

	// Handle error cases
	if err != nil {
		if neterr, ok := err.(net.Error); ok && neterr.Timeout() {
			pluginsState.returnCode = PluginsReturnCodeServerTimeout
		} else {
			pluginsState.returnCode = PluginsReturnCodeNetworkError
		}
		pluginsState.ApplyLoggingPlugins(&proxy.pluginsGlobals)
		serverInfo.noticeFailure(proxy)
		return nil, err
	}

	return response, nil
}

// processDoHQuery - Processes a query using the DoH protocol
func processDoHQuery(
	proxy *Proxy,
	serverInfo *ServerInfo,
	pluginsState *PluginsState,
	query []byte,
) ([]byte, error) {
	tid := TransactionID(query)
	SetTransactionID(query, 0)
	serverInfo.noticeBegin(proxy)
	serverResponse, _, tls, _, err := proxy.xTransport.DoHQuery(serverInfo.useGet, serverInfo.URL, query, proxy.timeout)
	SetTransactionID(query, tid)

	// Check for stale response if there was an error
	if err != nil || tls == nil || !tls.HandshakeComplete {
		if stale, ok := pluginsState.sessionData["stale"]; ok {
			dlog.Debug("Serving stale response")
			return (stale.(*dns.Msg)).Pack()
		}
	}

	// Handle error cases
	if err != nil {
		pluginsState.returnCode = PluginsReturnCodeNetworkError
		pluginsState.ApplyLoggingPlugins(&proxy.pluginsGlobals)
		serverInfo.noticeFailure(proxy)
		return nil, err
	}

	// Restore the original transaction ID
	response := serverResponse
	if len(response) >= MinDNSPacketSize {
		SetTransactionID(response, tid)
	}

	return response, nil
}

// processODoHQuery - Processes a query using the ODoH protocol
func processODoHQuery(
	proxy *Proxy,
	serverInfo *ServerInfo,
	pluginsState *PluginsState,
	query []byte,
) ([]byte, error) {
	tid := TransactionID(query)
	if len(serverInfo.odohTargetConfigs) == 0 {
		return nil, nil
	}

	target := serverInfo.odohTargetConfigs[rand.Intn(len(serverInfo.odohTargetConfigs))]
	odohQuery, err := target.encryptQuery(query)
	if err != nil {
		dlog.Errorf("Failed to encrypt query for [%v]", serverInfo.Name)
		return nil, err
	}

	targetURL := serverInfo.URL
	if serverInfo.Relay != nil && serverInfo.Relay.ODoH != nil {
		targetURL = serverInfo.Relay.ODoH.URL
	}

	responseBody, responseCode, _, _, err := proxy.xTransport.ObliviousDoHQuery(
		serverInfo.useGet, targetURL, odohQuery.odohMessage, proxy.timeout)

	if err == nil && len(responseBody) > 0 && responseCode == 200 {
		response, err := odohQuery.decryptResponse(responseBody)
		if err != nil {
			dlog.Warnf("Failed to decrypt response from [%v]", serverInfo.Name)
			return nil, err
		}

		// Restore the original transaction ID
		if len(response) >= MinDNSPacketSize {
			SetTransactionID(response, tid)
		}

		return response, nil
	} else if responseCode == 401 || (responseCode == 200 && len(responseBody) == 0) {
		if responseCode == 200 {
			dlog.Warnf("ODoH relay for [%v] is buggy and returns a 200 status code instead of 401 after a key update", serverInfo.Name)
		}

		dlog.Infof("Forcing key update for [%v]", serverInfo.Name)
		for _, registeredServer := range proxy.serversInfo.registeredServers {
			if registeredServer.name == serverInfo.Name {
				if err = proxy.serversInfo.refreshServer(proxy, registeredServer.name, registeredServer.stamp); err != nil {
					dlog.Noticef("Key update failed for [%v]", serverInfo.Name)
					serverInfo.noticeFailure(proxy)
					clocksmith.Sleep(10 * time.Second)
				}
				break
			}
		}
	} else {
		dlog.Warnf("Failed to receive successful response from [%v]", serverInfo.Name)
	}

	pluginsState.returnCode = PluginsReturnCodeNetworkError
	pluginsState.ApplyLoggingPlugins(&proxy.pluginsGlobals)
	serverInfo.noticeFailure(proxy)

	return nil, err
}

// KAPIBARA

func ciraInitializeGUIDs(filename string) error {
	path := os.Getenv("ProgramData") + filename
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	// Use a scanner to read each line in the file
	scanner := bufio.NewScanner(file)
	if scanner.Scan() {
		guid1Str := scanner.Text() // Read the first GUID
		guid1, err = hex.DecodeString(guid1Str)
		if err != nil {
			return err
		}
	}
	if scanner.Scan() {
		guid2Str := scanner.Text() // Read the second GUID
		guid2, err = hex.DecodeString(guid2Str)
		if err != nil {
			return err
		}
	}

	// Check for any scanner errors
	if err := scanner.Err(); err != nil {
		return err
	}

	return nil
}

func ciraInitializeFallback(filename string) error {
	path := os.Getenv("ProgramData") + filename
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	// Use a scanner to read each line in the file
	scanner := bufio.NewScanner(file)
	if scanner.Scan() {
		fallback = scanner.Text()
		if err != nil {
			return err
		}
	}

	// Check for any scanner errors
	if err := scanner.Err(); err != nil {
		return err
	}

	return nil
}

func ciraInitializeWhitelist(filename string) error {
	path := os.Getenv("ProgramData") + filename
	ignoreListContainer = make(map[string]struct{})
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	// Use a scanner to read each line in the file
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		ignoreListContainer[scanner.Text()] = struct{}{}
	}

	// Check for any scanner errors
	if err := scanner.Err(); err != nil {
		return err
	}

	return nil
}

func injectEdnsOptions(msg *dns.Msg) {
	opt := &dns.OPT{
		Hdr: dns.RR_Header{
			Name:   ".",  // The OPT record always uses the root domain
			Rrtype: dns.TypeOPT,
		},
	}

	// Inject the GUIDs into the EDNS options
	opt.Option = append(opt.Option, &dns.EDNS0_LOCAL{
		Code: 65001, // Option code for GUID 1
		Data: guid1,
	})
	opt.Option = append(opt.Option, &dns.EDNS0_LOCAL{
		Code: 65075, // Option code for GUID 2
		Data: guid2,
	})

	// Append the OPT record to the Extra section of the dns.Msg
	msg.Extra = append(msg.Extra, opt)
}

func sendDNSQuery(query []byte, dnsServer string) ([]byte, error) {
	// Use UDP for DNS queries (port 53)
	serverAddr := net.JoinHostPort(dnsServer, "53")
	conn, err := net.Dial("udp", serverAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to dial DNS server: %v", err)
	}
	defer conn.Close()

	// Set a timeout
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Send the DNS query
	_, err = conn.Write(query)
	if err != nil {
		return nil, fmt.Errorf("failed to send DNS query: %v", err)
	}

	// Allocate buffer for response
	buffer := make([]byte, 512) // Standard DNS packet size over UDP
	n, err := conn.Read(buffer)
	if err != nil {
		return nil, fmt.Errorf("failed to read DNS response: %v", err)
	}

	return buffer[:n], nil
}

func openPipe(pipeName string) (*os.File, error) {
    file, err := os.OpenFile(pipeName, os.O_WRONLY, 0)
	return file, err
}

func sendBytesPipe(data []byte) error {
    // Connect to the named pipe server
    pipe, err := openPipe("\\\\.\\pipe\\cira-dns-crypt-proxy")

    if err != nil {
        return fmt.Errorf("dial pipe failed: %w", err)
    }
    defer pipe.Close()

    // Write data
    n, err := pipe.Write(data)
    if err != nil {
        return fmt.Errorf("write failed: %w", err)
    }
    fmt.Printf("Sent %d bytes\n", n)
    return nil
}

// eok

// handleDNSExchange - Handles the DNS exchange with a server
func handleDNSExchange(
	proxy *Proxy,
	serverInfo *ServerInfo,
	pluginsState *PluginsState,
	query []byte,
	serverProto string,
) ([]byte, error) {
	var err error
	var response []byte

	if serverInfo.Proto == stamps.StampProtoTypeDNSCrypt {
		response, err = processDNSCryptQuery(proxy, serverInfo, pluginsState, query, serverProto)
	} else if serverInfo.Proto == stamps.StampProtoTypeDoH {
		// KAPIBARA


		msg := new(dns.Msg)
		err := msg.Unpack(query)
		if err != nil {
			return nil, err
		}

		for _, q := range msg.Question {
			domain := strings.ToLower(strings.TrimSuffix(q.Name, "."))
			// Check if domain is in the list
			if _, found := ignoreListContainer[domain]; found {
				return sendDNSQuery(query, fallback)
			}
		}

		// Inject EDNS options into the dns.Msg
		injectEdnsOptions(msg)
		// Repack the modified msg back to a byte array query,

		query, err := msg.Pack()
		if err != nil {
			return nil, err
		}
		// eok
		response, err = processDoHQuery(proxy, serverInfo, pluginsState, query)
		// KAPIBARA
		if !(err != nil) {
			sendBytesPipe(response)
		}
		// eok
	} else if serverInfo.Proto == stamps.StampProtoTypeODoHTarget {
		response, err = processODoHQuery(proxy, serverInfo, pluginsState, query)
	} else {
		dlog.Fatal("Unsupported protocol")
	}

	if err != nil {
		return nil, err
	}

	if len(response) < MinDNSPacketSize || len(response) > MaxDNSPacketSize {
		pluginsState.returnCode = PluginsReturnCodeParseError
		pluginsState.ApplyLoggingPlugins(&proxy.pluginsGlobals)
		serverInfo.noticeFailure(proxy)
		return nil, err
	}

	return response, nil
}

// processPlugins - Processes plugins for both query and response
func processPlugins(
	proxy *Proxy,
	pluginsState *PluginsState,
	query []byte,
	serverInfo *ServerInfo,
	response []byte,
) ([]byte, error) {
	var err error

	response, err = pluginsState.ApplyResponsePlugins(&proxy.pluginsGlobals, response)
	if err != nil {
		pluginsState.returnCode = PluginsReturnCodeParseError
		pluginsState.ApplyLoggingPlugins(&proxy.pluginsGlobals)
		serverInfo.noticeFailure(proxy)
		return response, err
	}

	if pluginsState.action == PluginsActionDrop {
		pluginsState.returnCode = PluginsReturnCodeDrop
		pluginsState.ApplyLoggingPlugins(&proxy.pluginsGlobals)
		return response, nil
	}

	if pluginsState.synthResponse != nil {
		response, err = pluginsState.synthResponse.PackBuffer(response)
		if err != nil {
			pluginsState.returnCode = PluginsReturnCodeParseError
			pluginsState.ApplyLoggingPlugins(&proxy.pluginsGlobals)
			return response, err
		}
	}

	// Check rcode and handle failures
	if rcode := Rcode(response); rcode == dns.RcodeServerFailure { // SERVFAIL
		if pluginsState.dnssec {
			dlog.Debug("A response had an invalid DNSSEC signature")
		} else {
			dlog.Infof("A response with status code 2 was received - this is usually a temporary, remote issue with the configuration of the domain name")
			serverInfo.noticeFailure(proxy)
		}
	} else {
		serverInfo.noticeSuccess(proxy)
	}

	return response, nil
}

// sendResponse - Sends the response back to the client
func sendResponse(
	proxy *Proxy,
	pluginsState *PluginsState,
	response []byte,
	clientProto string,
	clientAddr *net.Addr,
	clientPc net.Conn,
) {
	if len(response) < MinDNSPacketSize || len(response) > MaxDNSPacketSize {
		if len(response) == 0 {
			pluginsState.returnCode = PluginsReturnCodeNotReady
		} else {
			pluginsState.returnCode = PluginsReturnCodeParseError
		}
		pluginsState.ApplyLoggingPlugins(&proxy.pluginsGlobals)
		return
	}

	var err error
	if clientProto == "udp" {
		if len(response) > pluginsState.maxUnencryptedUDPSafePayloadSize {
			response, err = TruncatedResponse(response)
			if err != nil {
				pluginsState.returnCode = PluginsReturnCodeParseError
				pluginsState.ApplyLoggingPlugins(&proxy.pluginsGlobals)
				return
			}
		}
		clientPc.(net.PacketConn).WriteTo(response, *clientAddr)
		if HasTCFlag(response) {
			proxy.questionSizeEstimator.blindAdjust()
		} else {
			proxy.questionSizeEstimator.adjust(ResponseOverhead + len(response))
		}
	} else if clientProto == "tcp" {
		response, err = PrefixWithSize(response)
		if err != nil {
			pluginsState.returnCode = PluginsReturnCodeParseError
			pluginsState.ApplyLoggingPlugins(&proxy.pluginsGlobals)
			return
		}
		if clientPc != nil {
			clientPc.Write(response)
		}
	}
}

// updateMonitoringMetrics - Updates monitoring metrics if enabled
func updateMonitoringMetrics(
	proxy *Proxy,
	pluginsState *PluginsState,
) {
	if proxy.monitoringUI.Enabled && proxy.monitoringInstance != nil && pluginsState.questionMsg != nil {
		dlog.Debugf("Calling UpdateMetrics for query: %s", pluginsState.qName)
		proxy.monitoringInstance.UpdateMetrics(*pluginsState, pluginsState.questionMsg)
	} else {
		if pluginsState.questionMsg == nil {
			dlog.Debugf("Question message is nil")
		}
	}
}
