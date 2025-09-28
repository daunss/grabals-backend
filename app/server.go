package app

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/gorilla/mux"
	"github.com/joho/godotenv"
	"golang.org/x/time/rate"

	"github.com/anan112pcmec/Template/app/helper"
	routes_action "github.com/anan112pcmec/Template/app/routes"
	"github.com/anan112pcmec/Template/app/supabase_app"
)

type Server struct {
	Router *mux.Router
}

type Appsetting struct {
	AppName, AppConf, AppPort string
}

func enableCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", helper.Getenvi("ACCESS_CTRL", "Unauthorized"))
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == "OPTIONS" {
			return
		}
		next.ServeHTTP(w, r)
	})
}

type clientLimiter struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

var (
	clients   = make(map[string]*clientLimiter)
	muClients sync.Mutex
)

var (
	blockedIPs   = make(map[string]time.Time)
	muBlockedIPs sync.Mutex
)

type ipRequestInfo struct {
	count     int
	firstSeen time.Time
}

var (
	ipRequests   = make(map[string]*ipRequestInfo)
	muIpRequests sync.Mutex
)

func isBlocked(ip string) bool {
	muBlockedIPs.Lock()
	defer muBlockedIPs.Unlock()

	unblockTime, blocked := blockedIPs[ip]
	if !blocked {
		return false
	}

	if time.Now().After(unblockTime) {
		delete(blockedIPs, ip)
		return false
	}
	return true
}

func getLimiter(ip string) *rate.Limiter {
	muClients.Lock()
	defer muClients.Unlock()

	cl, exists := clients[ip]
	if !exists {
		reqLimitStr := helper.Getenvi("REQ_LIMIT", "5")
		burstLimitStr := helper.Getenvi("BURST_LIMIT", "100")

		reqLimitFloat, err := strconv.ParseFloat(reqLimitStr, 64)
		if err != nil {
			reqLimitFloat = 5
		}

		burstLimitInt, err := strconv.Atoi(burstLimitStr)
		if err != nil {
			burstLimitInt = 100
		}

		limiter := rate.NewLimiter(rate.Limit(reqLimitFloat), burstLimitInt)
		clients[ip] = &clientLimiter{
			limiter:  limiter,
			lastSeen: time.Now(),
		}
		return limiter
	}

	cl.lastSeen = time.Now()
	return cl.limiter
}

func cleanupClients() {
	for {
		time.Sleep(time.Minute)

		muClients.Lock()
		for ip, cl := range clients {
			if time.Since(cl.lastSeen) > 120*time.Minute {
				delete(clients, ip)
			}
		}
		muClients.Unlock()
	}
}

func rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			http.Error(w, "Invalid IP address", http.StatusInternalServerError)
			return
		}

		if isBlocked(ip) {
			fmt.Printf(" IP %s mencoba request saat masih diblokir\n", ip)
			return
		}

		muIpRequests.Lock()
		reqInfo, exists := ipRequests[ip]
		if !exists {
			reqInfo = &ipRequestInfo{count: 1, firstSeen: time.Now()}
			ipRequests[ip] = reqInfo
		} else {
			if time.Since(reqInfo.firstSeen) > 10*time.Second {
				reqInfo.count = 1
				reqInfo.firstSeen = time.Now()
			} else {
				reqInfo.count++
			}

			if reqInfo.count > 150 {
				muBlockedIPs.Lock()
				blockedIPs[ip] = time.Now().Add(5 * time.Minute)
				muBlockedIPs.Unlock()

				delete(ipRequests, ip)
				muIpRequests.Unlock()

				fmt.Printf("🚫 IP %s diblokir karena mengirim %d request dalam 10 detik\n", ip, reqInfo.count)
				http.Error(w, "Terlalu banyak request. Anda diblokir selama 5 menit.", http.StatusTooManyRequests)
				return
			}
		}
		muIpRequests.Unlock()

		limiter := getLimiter(ip)
		if !limiter.Allow() {
			http.Error(w, "Rate limit terlampaui", http.StatusTooManyRequests)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func blockIP(ip string, duration time.Duration) {
	muBlockedIPs.Lock()
	defer muBlockedIPs.Unlock()
	blockedIPs[ip] = time.Now().Add(duration)
	fmt.Printf("🚫 IP %s diblokir selama %v karena request mencurigakan\n", ip, duration)
}

func blockBadRequestsMiddleware(next http.Handler) http.Handler {
	patterns := []string{
		`(?i)\b(or|and)\b\s+\d+=\d+`, // or 1=1, and 2=2
		`(?i)union\s+select`,         // UNION SELECT
		`(?i)drop\s+table`,           // DROP TABLE
		`(?i)insert\s+into`,          // INSERT INTO
		`(?i)select\s+.+\s+from`,     // SELECT ... FROM
		`(?i)';--`,                   // Comment injection
		`(?i)sleep\(\d+\)`,           // sleep(10)

		// XSS
		"(?i)<script> .............</script>",

		`(?i)(wget|curl|exec)\s`,
	}

	var compiledPatterns []*regexp.Regexp
	for _, p := range patterns {
		re := regexp.MustCompile(p)
		compiledPatterns = append(compiledPatterns, re)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			ip = r.RemoteAddr // fallback kalau SplitHostPort gagal
		}

		if isBlocked(ip) {
			http.Error(w, "Forbidden: IP diblokir sementara karena request mencurigakan", http.StatusForbidden)
			return
		}

		checkPatterns := func(text string) bool {
			for _, re := range compiledPatterns {
				if re.MatchString(text) {
					return true
				}
			}
			return false
		}

		if checkPatterns(r.URL.RawQuery) || checkPatterns(r.URL.Path) {
			blockIP(ip, 10*time.Minute)
			http.Error(w, "Forbidden: Request mengandung pola berbahaya", http.StatusForbidden)
			return
		}

		headersToCheck := []string{"User-Agent", "Referer", "Cookie"}
		for _, h := range headersToCheck {
			if checkPatterns(r.Header.Get(h)) {
				blockIP(ip, 10*time.Minute)
				http.Error(w, "Forbidden: Request mengandung pola berbahaya", http.StatusForbidden)
				return
			}
		}

		if r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH" {
			if r.Body != nil {
				bodyBytes, err := io.ReadAll(r.Body)
				if err == nil {
					bodyStr := string(bodyBytes)
					if checkPatterns(bodyStr) {
						blockIP(ip, 10*time.Minute)
						http.Error(w, "Forbidden: Request mengandung pola berbahaya", http.StatusForbidden)
						return
					}
					r.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (server *Server) initialize(appconfig Appsetting) {
	fmt.Println("Inisialisasi server:", appconfig.AppName)

	server.Router = mux.NewRouter()

	server.Router.Use(blockBadRequestsMiddleware)
	server.Router.Use(enableCORS)
	server.Router.Use(rateLimitMiddleware)

	supabase_app.Connect()

	go cleanupClients()

	server.Router.Methods(http.MethodOptions).HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	server.Router.PathPrefix("/").Handler(http.HandlerFunc(
		routes_action.GetHandler(),
	)).Methods("GET")

	server.Router.PathPrefix("/").Handler(http.HandlerFunc(
		routes_action.PostHandler(),
	)).Methods("POST")

	server.Router.PathPrefix("/").Handler(http.HandlerFunc(
		routes_action.PutHandler(),
	)).Methods("PUT")

	server.Router.PathPrefix("/").Handler(http.HandlerFunc(
		routes_action.PatchHandler(),
	)).Methods("PATCH")

	server.Router.PathPrefix("/").Handler(http.HandlerFunc(
		routes_action.DeleteHandler(),
	)).Methods("DELETE")
}

func (server *Server) Run(alamat string) {
	fmt.Printf("Berjalan di port %s\n", alamat)
	log.Fatal(http.ListenAndServe(alamat, server.Router))
}

func Run() {
	err := godotenv.Load()
	if err != nil {
		log.Fatalf("Error di env")
	}
	var server = Server{}
	var appconfig = Appsetting{
		AppName: helper.Getenvi("APPNAME", "backend"),
		AppConf: helper.Getenvi("APPENV", "developmentcoy"),
		AppPort: helper.Getenvi("APPPORT", "8081"),
	}

	server.initialize(appconfig)
	server.Run(appconfig.AppPort)
}
