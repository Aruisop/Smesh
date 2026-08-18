package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	anomalySchema       = "sentinel.anomaly-result.v1"
	alertSchema         = "sentinel.threat-alert.v1"
	rulesVersion        = "threat-rules.v1"
	deadLetterStream    = inputStream + ":dlq"
	processedTTLSeconds = 604800
	maxStreamLength     = 5000
	maxAlertHistory     = 1000
)

const completeThreatEventScript = `
if redis.call('EXISTS', KEYS[8]) == 1 then
  redis.call('XACK', KEYS[1], ARGV[1], ARGV[2])
  redis.call('HDEL', KEYS[9], ARGV[2])
  return 0
end
if ARGV[4] ~= '' then
  redis.call('XADD', KEYS[2], 'MAXLEN', '~', ARGV[11], '*', 'data', ARGV[4])
  redis.call('PUBLISH', ARGV[13], ARGV[4])
  redis.call('ZADD', KEYS[3], ARGV[5], ARGV[4])
  redis.call('ZADD', KEYS[4], ARGV[6], ARGV[4])
  local alert_count = redis.call('ZCARD', KEYS[4])
  if alert_count > tonumber(ARGV[12]) then
    redis.call('ZREMRANGEBYRANK', KEYS[3], 0, alert_count - tonumber(ARGV[12]) - 1)
    redis.call('ZREMRANGEBYRANK', KEYS[4], 0, alert_count - tonumber(ARGV[12]) - 1)
  end
  redis.call('ZINCRBY', KEYS[5], ARGV[5], ARGV[7])
  redis.call('HINCRBY', KEYS[7], 'total_alerts', 1)
  if ARGV[8] == 'telecom' then
    redis.call('HINCRBY', KEYS[7], 'telecom_threats', 1)
  end
  if ARGV[9] == 'HIGH' then
    redis.call('HINCRBY', KEYS[7], 'high_threats', 1)
  end
end
redis.call('LPUSH', KEYS[6], ARGV[10])
redis.call('LTRIM', KEYS[6], 0, 999)
redis.call('HINCRBY', KEYS[7], 'total_events', 1)
redis.call('SET', KEYS[8], '1', 'EX', ARGV[3])
redis.call('XACK', KEYS[1], ARGV[1], ARGV[2])
redis.call('HDEL', KEYS[9], ARGV[2])
return 1
`

const deadLetterScript = `
redis.call('XADD', KEYS[2], 'MAXLEN', '~', ARGV[3], '*',
  'source_stream', KEYS[1],
  'source_message_id', ARGV[2],
  'consumer_group', ARGV[1],
  'error', ARGV[4],
  'data', ARGV[5])
redis.call('XACK', KEYS[1], ARGV[1], ARGV[2])
redis.call('HDEL', KEYS[3], ARGV[2])
return 1
`

func stableID(prefix, seed string) string {
	digest := sha256.Sum256([]byte(seed))
	return prefix + hex.EncodeToString(digest[:12])
}

func normalizeAnomalyResult(result *AnomalyResult, messageID, rawData string) error {
	if result.SchemaVersion != "" && result.SchemaVersion != anomalySchema {
		return fmt.Errorf("unsupported anomaly schema %q", result.SchemaVersion)
	}
	if result.EventID == "" {
		result.EventID = stableID("legacy-anomaly-", messageID+":"+rawData)
	}
	if result.SourceEventID == "" {
		result.SourceEventID = result.EventID
	}
	if result.CorrelationID == "" {
		result.CorrelationID = stableID("corr-", result.EventID)
	}
	if result.Timestamp == "" {
		result.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	result.SchemaVersion = anomalySchema
	return nil
}

func buildThreatAlert(result AnomalyResult) ThreatAlert {
	threatScore, explanation := calculateThreatScore(result)
	alertEventID := stableID("alert-", result.EventID)
	alert := ThreatAlert{
		SchemaVersion:    alertSchema,
		ID:               "ALERT-" + strings.ToUpper(strings.TrimPrefix(alertEventID, "alert-")),
		EventID:          alertEventID,
		SourceEventID:    result.EventID,
		CorrelationID:    result.CorrelationID,
		CausationID:      result.EventID,
		Timestamp:        result.Timestamp,
		CreatedAt:        time.Now().UTC().Format(time.RFC3339Nano),
		SrcIP:            result.SrcIP,
		DstIP:            result.DstIP,
		Protocol:         result.Protocol,
		DstPort:          result.DstPort,
		EventType:        result.EventType,
		AnomalyScore:     result.AnomalyScore,
		ThreatScore:      threatScore,
		Severity:         classifySeverity(threatScore),
		AlertType:        classifyAlertType(result),
		FailedAttempts:   result.FailedAuth,
		CellID:           result.CellID,
		RANContext:       result.RANContext,
		Domain:           getDomain(result.EventType),
		Synthetic:        result.Synthetic,
		ScenarioID:       result.ScenarioID,
		ScoreExplanation: explanation,
		RulesVersion:     rulesVersion,
		Model:            result.Model,
	}
	alert.Description = generateDescription(alert)
	return alert
}

func eventTimestampScore(timestamp string) float64 {
	parsed, err := time.Parse(time.RFC3339Nano, timestamp)
	if err != nil {
		return float64(time.Now().UTC().UnixMilli())
	}
	return float64(parsed.UnixMilli())
}

func completeThreatEvent(rdb *redis.Client, messageID string, alert ThreatAlert, trafficJSON string) (bool, error) {
	alertJSON := ""
	if alert.Severity != "NORMAL" {
		encoded, err := json.Marshal(alert)
		if err != nil {
			return false, fmt.Errorf("marshal alert: %w", err)
		}
		alertJSON = string(encoded)
	}

	dedupeKey := fmt.Sprintf("dedupe:%s:%s", consumerGroup, alert.SourceEventID)
	retryKey := fmt.Sprintf("retries:%s:%s", inputStream, consumerGroup)
	result, err := rdb.Eval(ctx, completeThreatEventScript, []string{
		inputStream,
		outputStream,
		alertsSortedSet,
		alertsTimeSet,
		attackerHashKey,
		trafficListKey,
		statsHashKey,
		dedupeKey,
		retryKey,
	},
		consumerGroup,
		messageID,
		processedTTLSeconds,
		alertJSON,
		alert.ThreatScore,
		eventTimestampScore(alert.Timestamp),
		alert.SrcIP,
		alert.Domain,
		alert.Severity,
		trafficJSON,
		maxStreamLength,
		maxAlertHistory,
		"sentinel:events",
	).Int()
	if err != nil {
		return false, err
	}
	return result == 1, nil
}

func recordThreatFailure(rdb *redis.Client, messageID, rawData string, processingError error, maxRetries int64) (bool, int64, error) {
	retryKey := fmt.Sprintf("retries:%s:%s", inputStream, consumerGroup)
	attempts, err := rdb.HIncrBy(ctx, retryKey, messageID, 1).Result()
	if err != nil {
		return false, 0, err
	}
	if attempts < maxRetries {
		return false, attempts, nil
	}

	errorText := fmt.Sprintf("%T: %v", processingError, processingError)
	if len(errorText) > 1000 {
		errorText = errorText[:1000]
	}
	if len(rawData) > 10000 {
		rawData = rawData[:10000]
	}
	_, err = rdb.Eval(ctx, deadLetterScript, []string{
		inputStream, deadLetterStream, retryKey,
	}, consumerGroup, messageID, maxStreamLength, errorText, rawData).Result()
	return err == nil, attempts, err
}

func processThreatMessage(rdb *redis.Client, message redis.XMessage, maxRetries int64) string {
	rawData := fmt.Sprint(message.Values["data"])
	var result AnomalyResult
	if err := json.Unmarshal([]byte(rawData), &result); err == nil {
		err = normalizeAnomalyResult(&result, message.ID, rawData)
		if err == nil {
			alert := buildThreatAlert(result)
			trafficEntry := map[string]interface{}{
				"schema_version": alertSchema,
				"event_id":       alert.EventID,
				"correlation_id": alert.CorrelationID,
				"timestamp":      result.Timestamp,
				"src_ip":         result.SrcIP,
				"dst_ip":         result.DstIP,
				"src_port":       result.SrcPort,
				"dst_port":       result.DstPort,
				"packet_size":    result.PacketSize,
				"protocol":       result.Protocol,
				"event_type":     result.EventType,
				"anomaly_score":  result.AnomalyScore,
				"threat_score":   alert.ThreatScore,
				"severity":       alert.Severity,
				"domain":         alert.Domain,
				"synthetic":      alert.Synthetic,
				"scenario_id":    alert.ScenarioID,
			}
			encodedTraffic, marshalErr := json.Marshal(trafficEntry)
			if marshalErr == nil {
				published, completionErr := completeThreatEvent(rdb, message.ID, alert, string(encodedTraffic))
				if completionErr == nil {
					if published {
						return "published"
					}
					return "duplicate"
				}
				err = completionErr
			} else {
				err = marshalErr
			}
		}
		deadLettered, attempts, failureErr := recordThreatFailure(rdb, message.ID, rawData, err, maxRetries)
		if failureErr != nil {
			return "failure-record-error"
		}
		if deadLettered {
			return "dead-lettered"
		}
		return "pending-retry-" + strconv.FormatInt(attempts, 10)
	} else {
		deadLettered, attempts, failureErr := recordThreatFailure(rdb, message.ID, rawData, err, maxRetries)
		if failureErr != nil {
			return "failure-record-error"
		}
		if deadLettered {
			return "dead-lettered"
		}
		return "pending-retry-" + strconv.FormatInt(attempts, 10)
	}
}

func recoverPending(rdb *redis.Client, consumerName string, minIdle time.Duration) ([]redis.XMessage, error) {
	messages, _, err := rdb.XAutoClaim(ctx, &redis.XAutoClaimArgs{
		Stream: inputStream, Group: consumerGroup, Consumer: consumerName,
		MinIdle: minIdle, Start: "0-0", Count: 10,
	}).Result()
	return messages, err
}
