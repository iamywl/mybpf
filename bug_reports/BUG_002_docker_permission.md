# BUG-002: Docker 시나리오 단독 실행 시 권한 문제

## 상태: 확인됨 (run_all.sh 통해 실행 시 정상)

## 발생일: 2026-03-16

## 문제 설명
`docker_test.sh`를 일반 사용자(c1_master1)로 단독 실행하면
Docker 소켓 접근 권한이 없어 모든 Docker 명령이 실패함.
`sudo docker`로 대체 시도하지만 비밀번호 프롬프트로 실패.

## 에러 메시지
```
permission denied while trying to connect to the docker API at unix:///var/run/docker.sock
sudo: a terminal is required to read the password
```

## 원인 분석
- c1_master1 사용자가 `docker` 그룹에 미포함
- Docker 소켓(/var/run/docker.sock)은 root:docker 소유
- 비대화형 환경에서 sudo 비밀번호 입력 불가

## 해결 방법
`run_all.sh`를 `sudo bash run_all.sh`로 실행하면 root 권한으로
모든 시나리오(Docker 포함)가 정상 동작함.

단독 실행이 필요한 경우:
```bash
sudo bash scenarios/docker_test.sh
```

또는 docker 그룹에 사용자 추가:
```bash
sudo usermod -aG docker c1_master1
# 재로그인 필요
```

## 영향
- `run_all.sh` (sudo로 실행): 영향 없음
- `docker_test.sh` 단독 실행: Docker 명령 전부 실패
- 다른 시나리오: 영향 없음
