package main

import (
	"context"
	"fmt"
	"log"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// AnomalyResult represents a scored log from the anomaly detector
type AnomalyResult struct {
	SchemaVersion string                 `json:"schema_version"`
	EventID       string                 `json:"event_id"`
	SourceEventID string                 `json:"source_event_id"`
	CorrelationID string                 `json:"correlation_id"`
	CausationID   string                 `json:"causation_id"`
	Timestamp     string                 `json:"timestamp"`
	SrcIP         string                 `json:"src_ip"`
	DstIP         string                 `json:"dst_ip"`
	Protocol      string                 `json:"protocol"`
	PacketSize    int                    `json:"packet_size"`
	SrcPort       int                    `json:"src_port"`
	DstPort       int                    `json:"dst_port"`
	FailedAuth    int                    `json:"failed_auth"`
	RequestRate   float64                `json:"request_rate"`
	IPEntropy     float64                `json:"ip_entropy"`
	EventType     string                 `json:"event_type"`
	AnomalyScore  float64                `json:"anomaly_score"`
	IsAnomalous   bool                   `json:"is_anomalous"`
	Status        string                 `json:"status"`
	Synthetic     bool                   `json:"synthetic"`
	ScenarioID    string                 `json:"scenario_id,omitempty"`
	Producer      map[string]interface{} `json:"producer,omitempty"`
	Model         map[string]interface{} `json:"model,omitempty"`
	// O-RAN fields (optional)
	CellID     string                 `json:"cell_id,omitempty"`
	RANContext map[string]interface{} `json:"ran_context,omitempty"`
}

// ThreatAlert is the final scored alert
type ThreatAlert struct {
	SchemaVersion    string                 `json:"schema_version"`
	ID               string                 `json:"id"`
	EventID          string                 `json:"event_id"`
	SourceEventID    string                 `json:"source_event_id"`
	CorrelationID    string                 `json:"correlation_id"`
	CausationID      string                 `json:"causation_id"`
	Timestamp        string                 `json:"timestamp"`
	CreatedAt        string                 `json:"created_at"`
	SrcIP            string                 `json:"src_ip"`
	DstIP            string                 `json:"dst_ip"`
	Protocol         string                 `json:"protocol"`
	DstPort          int                    `json:"dst_port"`
	EventType        string                 `json:"event_type"`
	AnomalyScore     float64                `json:"anomaly_score"`
	ThreatScore      float64                `json:"threat_score"`
	Severity         string                 `json:"severity"`
	AlertType        string                 `json:"alert_type"`
	FailedAttempts   int                    `json:"failed_attempts"`
	Description      string                 `json:"description"`
	CellID           string                 `json:"cell_id,omitempty"`
	RANContext       map[string]interface{} `json:"ran_context,omitempty"`
	Domain           string                 `json:"domain"` // "network" or "telecom"
	Synthetic        bool                   `json:"synthetic"`
	ScenarioID       string                 `json:"scenario_id,omitempty"`
	ScoreExplanation ScoreExplanation       `json:"score_explanation"`
	RulesVersion     string                 `json:"rules_version"`
	Model            map[string]interface{} `json:"model,omitempty"`
}

type ScoreContribution struct {
	Rule         string  `json:"rule"`
	Contribution float64 `json:"contribution"`
	Reason       string  `json:"reason"`
}

type ScoreExplanation struct {
	BaseScore     float64             `json:"base_score"`
	Contributions []ScoreContribution `json:"contributions"`
	Total         float64             `json:"total"`
}

const (
	inputStream     = "anomaly_results"
	outputStream    = "threat_alerts"
	consumerGroup   = "threat_engine_group"
	alertsSortedSet = "alerts_by_score"
	alertsTimeSet   = "alerts_by_time"
	attackerHashKey = "attacker_ips"
	trafficListKey  = "recent_traffic"
	statsHashKey    = "dashboard_stats"
)

var ctx = context.Background()

func getEnv(key, fallback string) string {
	if val, ok := os.LookupEnv(key); ok {
		return val
	}
	return fallback
}

func classifySeverity(score float64) string {
	switch {
	case score >= 0.8:
		return "HIGH"
	case score >= 0.6:
		return "MEDIUM"
	case score >= 0.3:
		return "SUSPICIOUS"
	default:
		return "NORMAL"
	}
}

// classifyAlertType — supports both standard and O-RAN telecom events
func classifyAlertType(result AnomalyResult) string {
	switch result.EventType {
	case "brute_force":
		return "Brute Force Attempt"
	case "port_scan":
		return "Port Scanning Detected"
	case "dns_anomaly":
		return "Unusual DNS Activity"
	case "packet_spike":
		return "Abnormal Traffic Spike"
	// O-RAN / Telecom-specific event types
	case "rogue_basestation":
		return "Rogue gNB Detection"
	case "handover_hijack":
		return "Unauthorized Handover Manipulation"
	case "signaling_storm":
		return "NAS/RRC Signaling Storm"
	case "unauthorized_slice_access":
		return "Unauthorized Network Slice Access"
	case "imsi_catcher":
		return "IMSI Catcher / Fake Cell Activity"
	default:
		if result.IsAnomalous {
			return "Anomalous Network Activity"
		}
		return "Normal Traffic"
	}
}

// getDomain — determines if event is network or telecom domain
func getDomain(eventType string) string {
	switch eventType {
	case "rogue_basestation", "handover_hijack", "signaling_storm",
		"unauthorized_slice_access", "imsi_catcher":
		return "telecom"
	default:
		return "network"
	}
}

func generateDescription(alert ThreatAlert) string {
	switch alert.AlertType {
	case "Brute Force Attempt":
		return fmt.Sprintf("Possible brute force attack detected from %s. Failed login attempts: %d",
			alert.SrcIP, alert.FailedAttempts)
	case "Port Scanning Detected":
		return fmt.Sprintf("Port scanning activity detected from %s targeting port %d",
			alert.SrcIP, alert.DstPort)
	case "Unusual DNS Activity":
		return fmt.Sprintf("Unusual DNS query volume detected from %s",
			alert.SrcIP)
	case "Abnormal Traffic Spike":
		return fmt.Sprintf("Abnormal packet frequency detected from %s (anomaly score: %.2f)",
			alert.SrcIP, alert.AnomalyScore)
	// O-RAN descriptions
	case "Rogue gNB Detection":
		cellID := alert.CellID
		if cellID == "" {
			cellID = "unknown"
		}
		return fmt.Sprintf("Rogue base station attempting to impersonate cell %s. Source: %s. Potential MITM attack on RAN infrastructure.",
			cellID, alert.SrcIP)
	case "Unauthorized Handover Manipulation":
		return fmt.Sprintf("Unauthorized X2/Xn handover manipulation from %s forcing UE migration. A3 event offset tampering suspected.",
			alert.SrcIP)
	case "NAS/RRC Signaling Storm":
		return fmt.Sprintf("Signaling storm detected from %s overwhelming AMF. Excessive RRC Setup/NAS Attach requests at %.0f req/s.",
			alert.SrcIP, alert.ThreatScore*1000)
	case "Unauthorized Network Slice Access":
		return fmt.Sprintf("Unauthorized access attempt to protected network slice from %s. Failed authentication on S-NSSAI boundary.",
			alert.SrcIP)
	case "IMSI Catcher / Fake Cell Activity":
		return fmt.Sprintf("IMSI catcher activity near cell %s from %s. Identity capture and potential 5G → 4G downgrade attack.",
			alert.CellID, alert.SrcIP)
	default:
		return fmt.Sprintf("Network activity from %s scored %.2f",
			alert.SrcIP, alert.ThreatScore)
	}
}

func calculateThreatScore(result AnomalyResult) (float64, ScoreExplanation) {
	baseScore := math.Max(0, math.Min(1, result.AnomalyScore))
	score := baseScore
	contributions := make([]ScoreContribution, 0, 5)
	addContribution := func(rule string, amount float64, reason string) {
		before := score
		score = math.Min(1.0, score+amount)
		applied := math.Round((score-before)*10000) / 10000
		if applied > 0 {
			contributions = append(contributions, ScoreContribution{
				Rule: rule, Contribution: applied, Reason: reason,
			})
		}
	}

	// Standard threat boosting
	if result.FailedAuth > 5 {
		addContribution("failed-auth", float64(result.FailedAuth)*0.005,
			fmt.Sprintf("%d failed authentication attempts", result.FailedAuth))
	}
	if result.RequestRate > 50 {
		addContribution("high-request-rate", 0.10,
			fmt.Sprintf("request rate %.1f/s exceeds 50/s", result.RequestRate))
	}
	if result.EventType == "brute_force" || result.EventType == "port_scan" {
		addContribution("known-network-technique", 0.15,
			fmt.Sprintf("event classified as %s", result.EventType))
	}
	if result.IPEntropy > 0.7 {
		addContribution("high-ip-entropy", 0.05,
			fmt.Sprintf("IP entropy %.2f exceeds 0.70", result.IPEntropy))
	}

	// O-RAN/Telecom event boosting — these are inherently high-severity
	switch result.EventType {
	case "rogue_basestation":
		addContribution("ran-rogue-basestation", 0.30, "rogue cell impersonation affects the RAN trust boundary")
	case "handover_hijack":
		addContribution("ran-handover-hijack", 0.25, "unauthorized mobility control can redirect active sessions")
	case "signaling_storm":
		addContribution("ran-signaling-storm", 0.20, "control-plane signaling volume can exhaust AMF or gNB capacity")
	case "unauthorized_slice_access":
		addContribution("ran-slice-isolation", 0.22, "attempt crosses a protected network-slice boundary")
	case "imsi_catcher":
		addContribution("ran-identity-capture", 0.28, "subscriber identity capture threatens privacy and authentication")
	}

	total := math.Round(score*10000) / 10000
	return total, ScoreExplanation{
		BaseScore:     math.Round(baseScore*10000) / 10000,
		Contributions: contributions,
		Total:         total,
	}
}

func main() {
	redisHost := getEnv("REDIS_HOST", "localhost")
	redisPort := getEnv("REDIS_PORT", "6379")
	redisPass := getEnv("REDIS_PASSWORD", "")
	redisUsername := getEnv("REDIS_USERNAME", "default")
	redisAddr := fmt.Sprintf("%s:%s", redisHost, redisPort)
	consumerName := getEnv("THREAT_CONSUMER_NAME", "")
	if consumerName == "" {
		hostname, _ := os.Hostname()
		consumerName = fmt.Sprintf("engine-%s-%d", strings.ReplaceAll(hostname, " ", "-"), os.Getpid())
	}
	maxRetries, err := strconv.ParseInt(getEnv("STREAM_MAX_RETRIES", "3"), 10, 64)
	if err != nil || maxRetries < 1 {
		log.Fatal("[ThreatEngine] STREAM_MAX_RETRIES must be a positive integer")
	}
	recoveryIdle, err := time.ParseDuration(getEnv("STREAM_RECOVERY_IDLE", "60s"))
	if err != nil || recoveryIdle <= 0 {
		log.Fatal("[ThreatEngine] STREAM_RECOVERY_IDLE must be a positive duration")
	}
	recoveryInterval, err := time.ParseDuration(getEnv("STREAM_RECOVERY_INTERVAL", "30s"))
	if err != nil || recoveryInterval <= 0 {
		log.Fatal("[ThreatEngine] STREAM_RECOVERY_INTERVAL must be a positive duration")
	}

	log.Printf("[ThreatEngine v4.0] Connecting to Redis at %s", redisAddr)
	rdb := redis.NewClient(&redis.Options{
		Addr:         redisAddr,
		Username:     redisUsername,
		Password:     redisPass,
		DB:           0,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
	})

	for {
		if err := rdb.Ping(ctx).Err(); err != nil {
			log.Printf("[ThreatEngine] Waiting for Redis... (%v)", err)
			time.Sleep(2 * time.Second)
			continue
		}
		break
	}
	log.Println("[ThreatEngine] Successfully Connected to Redis.")

	err = rdb.XGroupCreateMkStream(ctx, inputStream, consumerGroup, "0").Err()
	if err != nil && !strings.Contains(err.Error(), "BUSYGROUP") {
		log.Fatalf("[ThreatEngine] Could not create consumer group: %v", err)
	}

	log.Printf("[ThreatEngine] Listening on '%s' as consumer '%s'", inputStream, consumerName)

	processed := 0
	lastRecovery := time.Time{}

	for {
		if time.Since(lastRecovery) >= recoveryInterval {
			pending, recoveryErr := recoverPending(rdb, consumerName, recoveryIdle)
			if recoveryErr != nil && recoveryErr != redis.Nil {
				log.Printf("[ThreatEngine] Pending recovery error: %v", recoveryErr)
			} else if len(pending) > 0 {
				for _, msg := range pending {
					disposition := processThreatMessage(rdb, msg, maxRetries)
					if disposition == "published" {
						processed++
					}
					log.Printf("[ThreatEngine] Recovered message %s: %s", msg.ID, disposition)
				}
			}
			lastRecovery = time.Now()
		}

		streams, err := rdb.XReadGroup(ctx, &redis.XReadGroupArgs{
			Group:    consumerGroup,
			Consumer: consumerName,
			Streams:  []string{inputStream, ">"},
			Count:    10,
			Block:    2 * time.Second,
		}).Result()

		if err != nil {
			if err != redis.Nil {
				log.Printf("[ThreatEngine] Read error: %v", err)
				time.Sleep(2 * time.Second)
			}
			continue
		}

		for _, stream := range streams {
			for _, msg := range stream.Messages {
				disposition := processThreatMessage(rdb, msg, maxRetries)
				if disposition == "published" {
					processed++
				}
				if disposition != "published" && disposition != "duplicate" {
					log.Printf("[ThreatEngine] Message %s: %s", msg.ID, disposition)
				}
				if processed > 0 && processed%20 == 0 {
					log.Printf("[ThreatEngine] Atomically processed %d events", processed)
				}
			}
		}
	}
}
