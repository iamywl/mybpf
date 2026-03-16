#!/bin/bash
# Redis 시나리오 테스트 - 다양한 Redis 명령어로 syscall 유발
# 사전 조건: redis-server 가 실행 중이어야 함

echo "=== Redis Scenario Test ==="
echo "PID: $$"

REDIS_CLI="redis-cli"

# 1. 기본 SET/GET (socket send/recv)
echo "[1] Basic SET/GET operations"
for i in $(seq 1 100); do
    $REDIS_CLI SET "ebpf:key:$i" "value_$i_$(date +%s%N)" > /dev/null
done
for i in $(seq 1 100); do
    $REDIS_CLI GET "ebpf:key:$i" > /dev/null
done

# 2. 대량 데이터 쓰기 (큰 write syscall)
echo "[2] Large value writes"
LARGE_VALUE=$(python3 -c "print('X' * 10000)")
for i in $(seq 1 20); do
    $REDIS_CLI SET "ebpf:large:$i" "$LARGE_VALUE" > /dev/null
done

# 3. List 연산 (LPUSH, RPUSH, LRANGE)
echo "[3] List operations"
for i in $(seq 1 200); do
    $REDIS_CLI LPUSH "ebpf:list" "item_$i" > /dev/null
done
$REDIS_CLI LRANGE "ebpf:list" 0 -1 > /dev/null
$REDIS_CLI LLEN "ebpf:list" > /dev/null

# 4. Hash 연산
echo "[4] Hash operations"
for i in $(seq 1 50); do
    $REDIS_CLI HSET "ebpf:hash" "field_$i" "val_$i" > /dev/null
done
$REDIS_CLI HGETALL "ebpf:hash" > /dev/null

# 5. Set 연산
echo "[5] Set operations"
for i in $(seq 1 100); do
    $REDIS_CLI SADD "ebpf:set1" "member_$i" > /dev/null
done
for i in $(seq 50 150); do
    $REDIS_CLI SADD "ebpf:set2" "member_$i" > /dev/null
done
$REDIS_CLI SINTER "ebpf:set1" "ebpf:set2" > /dev/null
$REDIS_CLI SUNION "ebpf:set1" "ebpf:set2" > /dev/null

# 6. Sorted Set (정렬 연산 → CPU + 메모리)
echo "[6] Sorted set operations"
for i in $(seq 1 100); do
    $REDIS_CLI ZADD "ebpf:zset" "$((RANDOM % 1000))" "member_$i" > /dev/null
done
$REDIS_CLI ZRANGEBYSCORE "ebpf:zset" 0 500 > /dev/null
$REDIS_CLI ZRANK "ebpf:zset" "member_50" > /dev/null

# 7. Pipeline (배치 명령어 → 적은 syscall)
echo "[7] Pipeline operations"
(
    for i in $(seq 1 100); do
        echo "SET ebpf:pipe:$i value_$i"
    done
) | $REDIS_CLI --pipe > /dev/null 2>&1

# 8. Pub/Sub (백그라운드 subscriber)
echo "[8] Pub/Sub test"
timeout 3 $REDIS_CLI SUBSCRIBE "ebpf:channel" > /dev/null 2>&1 &
SUB_PID=$!
sleep 0.5
for i in $(seq 1 10); do
    $REDIS_CLI PUBLISH "ebpf:channel" "message_$i" > /dev/null
done
wait $SUB_PID 2>/dev/null

# 9. SAVE (디스크 I/O → fsync, write)
echo "[9] BGSAVE (disk I/O)"
$REDIS_CLI BGSAVE > /dev/null

# 10. Cleanup
echo "[10] Cleanup"
$REDIS_CLI EVAL "for _,k in ipairs(redis.call('KEYS','ebpf:*')) do redis.call('DEL',k) end" 0 > /dev/null

echo "=== Redis Scenario Complete ==="
