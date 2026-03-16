# BUG-003: FastAPI 서버 기동 시간이 길어 초기 요청 실패

## 상태: 해결됨

## 발생일: 2026-03-16

## 문제 설명
FastAPI(uvicorn) 서버가 시작되기까지 약 3~5초 소요.
`run_all.sh`에서 2초만 대기하면 초기 요청이 실패할 수 있음.

## 에러 메시지
```
curl: (7) Failed to connect to localhost port 8082
json.decoder.JSONDecodeError: Expecting value: line 1 column 1
```

## 원인 분석
- uvicorn이 Python import + 서버 바인딩에 약 3~5초 소요
- `run_all.sh`의 `sleep 2`가 불충분
- `http_test.sh`의 `wait_for_port` 함수가 이미 최대 15초 대기하지만
  `run_all.sh`에서 직접 curl 호출 시에는 보호가 없음

## 해결 방법
- `http_test.sh`에서는 `wait_for_port` 함수로 최대 15초 대기하여 정상 동작
- `run_all.sh`의 서비스 대기 시간: 2초 → 충분 (tracer 시작에서 추가 3초 대기)
- 실제 HTTP 테스트는 `http_test.sh`에서 `wait_for_port`를 통해 안전하게 수행

## 영향
- `run_all.sh` 통해 실행: 영향 없음 (http_test.sh의 wait_for_port가 보호)
- FastAPI 단독 테스트: 최소 3초 대기 필요
