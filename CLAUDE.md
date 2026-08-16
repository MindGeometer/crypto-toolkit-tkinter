# CLAUDE.md

이 파일은 Claude Code (claude.ai/code)가 이 저장소에서 작업할 때 참고하는 가이드입니다.

## 앱 실행

```bash
python app.py
```

표준 라이브러리 외에 별도 의존성 없음 — `tkinter`는 Python에 기본 포함되어 있고, `pyperclip`은 `ciphers/pyperclip.py`에 로컬로 번들되어 있음.

## 아키텍처

`ciphers/` 폴더의 암호화 모듈과 단일 파일 tkinter 데스크톱 앱(`app.py`)으로 구성됨.

**`app.py`** (약 4900줄): UI 관련 코드 전체와 일부 암호의 인패널(in-panel) 구현이 담겨 있음. reverse·Caesar뿐 아니라 **Affine(`affine_translate`)·RSA 키생성(`_rsa_generate_keypair`)·Simple Sub 부분변환(`_ss_partial_translate`)** 등은 모듈이 아니라 `app.py` 안에 직접 구현돼 있음(순수 알고리즘은 `ciphers/` 모듈, GUI 편의 래퍼는 app.py에 두는 패턴). 진입점은 `CipherToolApp(tk.Tk)`로, 사이드바 + 우측 패널 레이아웃을 구성함. 사이드바 항목 클릭 시 `_select_cipher(idx)`가 호출되고, 현재 패널을 제거한 뒤 `_build_*_panel()` 메서드 중 하나로 새 패널을 구성함.

**`ciphers/`**: 대부분 *Cracking Codes with Python* (BSD 라이선스)에서 가져온 독립 암호화 모듈들. CLI로도 단독 실행 가능하며 GUI는 이들을 import해서 씀:
- `transpositionEncrypt.py` / `transpositionDecrypt.py` / `transpositionHacker.py` — 열 전치 암·복호·해킹
- `caesarCipher.py` / `caesarHacker.py` — 시저 암·복호·해킹(교재 원본; GUI는 자체 구현도 병용)
- `affineCipher.py` / `affineHacker.py` — 아핀 암호 `C=(P·A+B) mod n`; `cryptomath.findModInverse`로 복호
- `simpleSubCipher.py` / `simpleSubHacker.py` — 단순치환(A–Z 순열 키); 해커는 **단어 패턴 분석**(`wordPatterns.py`) 기반 제약 전파
- `vigenereCipher.py` — Vigenère 암·복호화 (`encryptMessage` / `decryptMessage`)
- `freqAnalysis.py` — `englishFreqMatchScore()`: 글자 빈도를 영어 기준과 비교해 0~12점 반환; `getLetterCount`/`getFrequencyOrder`
- `vigenereHacker.py` — 카시스키 검사·열 추출·빈도분석 서브루틴; `findRepeatSequencesSpacings`의 off-by-one(바깥·안쪽 루프 모두 `len-seqLen+1`로 수정됨)
- `vigenereDictionaryHacker.py` — CLI 참조용으로 포함; GUI는 직접 호출하지 않음
- `detectEnglish.py` — Auto Decrypt 기능에서 사용하는 영어 감지 모듈; import 시점에 `dictionary.txt`를 로드함
- `playfairCipher.py` — Playfair 다이그래프 치환 암호 (`encryptMessage` / `decryptMessage` / `buildSquare`); `J=I` 병합, 이중글자·홀수 끝글자에 filler 삽입
- `bookCipher.py` — 책 암호; `buildLetterIndex`로 글자→단어위치 인덱스 구성, `encryptMessage`/`decryptMessage`
- `publicKeyCipher.py` / `makePublicPrivateKeys.py` / `primeNum.py` — RSA 공개키 암호·키생성·소수생성; `al_sweigart_pubkey.txt`·`al_sweigart_privkey.txt`는 교재 제공 샘플 키 파일(형식 `keySize,n,e|d`)
- `cryptomath.py` — `gcd`·`findModInverse` (Affine·RSA 공용)
- `wordPatterns.py` / `makeWordPatterns.py` — 43K+ 단어 패턴 사전(import만으로 로드, ~1.5MB)과 그 생성기; Simple Sub 해킹의 핵심 데이터
- `pyperclip.py` — 클립보드 유틸리티, 로컬 번들

> ⚠️ `wordPatterns.py`(~1.5MB)와 `dictionary.txt`(~450KB)는 **import/초기화 시점에 전부 로드**됨 — 첫 Simple Sub·Auto Decrypt 사용 시 지연이 있을 수 있음.

**Cipher registry** (`app.py`의 `CIPHERS` 리스트, 현재 10종): Reverse · Caesar · Transposition · Affine · Simple Sub · Playfair · Vigenère Cipher 1 · Vigenère Cipher 2 · Book · RSA Public-Key. 새 암호를 추가하려면 이 리스트에 `{name, type, description}` dict를 추가하고, 대응하는 `_build_*_panel()` 메서드를 구현한 뒤 `_select_cipher()`에 연결해야 함. **패널 메서드는 암호별 접두사 규약**을 따름: `_cc_`(Caesar) · `_tp_`(Transposition) · `_af_`(Affine) · `_ss_`(Simple Sub) · `_pf_`(Playfair) · `_vg_`(Vigenère 1) · `_fa_`(Vigenère 2/빈도분석) · `_bk_`(Book) · `_rsa_`(RSA). 액션 규약은 `_[접두사]run/hack/clear/...`.

**Auto Decrypt** (Caesar·Transposition·Vigenère 패널): `self.after()` 콜백을 사용해 UI가 멈추지 않도록 함. `_cc_hack_running` / `_tp_hack_running` 불리언 플래그가 각 단계를 제어함. Caesar는 2000ms마다 한 단계씩 진행해 사용자가 각 시도를 읽을 수 있도록 하고, Transposition은 `detectEnglish.isEnglish()`를 호출해 첫 번째 매칭 시 중단함.

**Vigenère Cipher 1 탭 · Auto Decrypt** (`_vg_` 접두사): 두 종류의 Auto Decrypt 버튼(사전 / 빈도분석)을 별도로 제공. 사전 공격은 `detectEnglish.ENGLISH_WORDS`를 키로 순회, 빈도분석은 카시스키+`itertools.product` 조합탐색. 둘 다 **제너레이터 + `self.after()` 30ms 예산 펌프** 방식으로 동작 — Caesar·Transposition의 단순 스테핑과 달리 호출당 여러 후보를 처리하면서도 UI 응답성을 유지함. 첫 영어 후보에서 멈추되, "계속 찾기" 클릭 시 **같은 제너레이터를 이어서** 재개(원본 CLI의 "D for done" 동작을 GUI로 옮긴 형태). 별도의 읽기 전용 진행(PROGRESS) 텍스트 박스에 탐색 로그를 실시간 표시.

**Vigenère Cipher 2 탭** (구 "Frequency Analysis", `_fa_` 접두사): 암호가 아니라 분석 도구. 패널이 창보다 길어서 전체를 **스크롤 캔버스**(`self._fa_scan` + 세로 스크롤바)로 감쌈 — 실제 콘텐츠 프레임(`outer`)을 `holder` 안에 `create_window`로 얹고, `holder`의 `<Configure>`에서 `scrollregion`을, `scan`의 `<Configure>`에서 내부 폭을 맞춤. 휠/트랙패드는 `_fa_on_wheel`이 처리하되 포인터가 Text 박스 위에 있으면 그 박스가 스스로 스크롤하도록 양보. 휠은 `bind_all`로 걸고 탭 전환·홈 이동 시 `_select_cipher`/`_show_home`의 `unbind_all("<MouseWheel>")`로 정리됨.

카운팅은 **원본 vigenereHacker/교재 방식**을 따름: `freqAnalysis.getLetterCount`로 **A–Z만, 대소문자 통일(대문자)** 로 세고 공백·구두점 등은 제외(제외 체크박스는 없앰). 막대 렌더는 `_fa_render_bars(canvas, counts)`로 추출돼 메인 차트(`_fa_draw_chart`)와 서브키 미니 차트가 공유함 — 빈도 정렬이 아니라 **항상 A–Z 26개를 알파벳 순서**로 그리고(등장하지 않은 글자는 빈 막대), y축 %·격자선·글자 라벨·막대 위 카운트를 렌더하며 최다 빈도 글자를 초록으로 강조. counts를 캔버스에 stash해 `<Configure>`(리사이즈) 시 `_fa_redraw_canvas`가 다시 그림. 매트플롯립 없이 홈 화면 cipher wheel처럼 캔버스에 직접 그림. 띄어쓰기 없는 암호문에도 동작 — `isEnglish`가 무력한 상황에서 영어 빈도 프로파일과 대조해 치환·Vigenère 암호를 깨는 용도.

그래프 아래에 **카시스키 테스트 버튼**(`_fa_kasiski`)과 읽기 전용·스크롤 결과 박스(row 9, `_make_textbox(editable=False)` — 세로 스크롤바 내장)가 있음. INPUT에 대해 `vigenereHacker.findRepeatSequencesSpacings`로 반복 3~5자 시퀀스를 찾아, 각 시퀀스의 출현 횟수(정제 메시지에서 overlapping count)와 간격(spacings)을 출현 많은 순으로 나열하고, 상단 요약에 `getUsefulFactors`+`getMostCommonFactors`로 산출한 유력 키 길이·흔한 인수 Top을 표기함. 이 팩터 계산 동안엔 `vigenereHacker.MAX_KEY_LENGTH`를 16으로 고정했다가 복원해 Vigenère 탭 설정과 무관하게 결과가 안정적임(카시스키는 letters-only라 제외 체크박스의 영향은 없음). INPUT 편집·Clear 시 `_fa_reset_kasiski`로 이전 결과를 지워 화면과 불일치하지 않게 함.

그 아래에 **서브키 분할기**(row 10 키 길이 Spinbox + row 11 동적 섹션 컨테이너 `_fa_sub_container`)가 있음. `_fa_sub_len_var`(1~40, `trace_add`로 라이브)에 자연수 키 길이 L을 넣으면 `_fa_update_subkeys`가 `vigenereHacker.getNthSubkeysLetters(nth, L, msg.upper())`를 nth=1..L로 호출해 L개 서브키 문자열(각 열: index nth-1, nth-1+L, nth-1+2L, …)을 만들고, **각 서브키마다 독립 섹션**을 세로로 쌓음. getNthSubkeysLetters는 A–Z만 남기므로 msg를 대문자화해서 넘김(소문자면 전부 스킵됨에 주의).

각 섹션 구성: 헤더 + **한 글자(A–Z) 하위키 입력란**(`Entry`+`StringVar`) + `원본:` 문자열 라벨 + `복호화:` 문자열 라벨 + 미니 차트 Canvas. 하위키를 입력하면 `_fa_decrypt_section`이 값을 단일 대문자로 정규화(`_fa_normalizing` 가드로 재진입 방지)한 뒤 `vg_decrypt(letter, s)`(1글자 키 = 시저 시프트)로 그 열을 복호화해 `복호화:` 라벨에 표시하고, **미니 차트는 복호화된 문자열의 빈도**로 그림(키 미입력 시엔 원본 기준). 즉 위치별 하위키가 Vigenère 키의 각 자리 글자이며, 각 열이 영어 프로파일(E·T·A…)에 맞을 때까지 하위키를 돌리면 키를 복원할 수 있음. 섹션은 L이 바뀔 때만 재생성(`_fa_build_sub_sections`/`_fa_clear_sub_sections`)하고, INPUT만 바뀌면 기존 섹션의 문자열을 갱신 후 현재 하위키로 재복호화. 무효 키길이면 `_fa_show_sub_message`로 안내 문구만 표시.

**스크롤 위치 고정**: 섹션 재생성 시 전체 콘텐츠 높이가 바뀌면 스크롤 캔버스(`_fa_scan`)는 스크롤 *비율*을 유지하므로 화면이 위/아래로 튐. 이를 막기 위해 `_fa_update_subkeys`는 재생성이 필요할 때(`rebuild`)만 재생성 직전의 절대 최상단 픽셀(`scan.canvasy(0)`)을 저장했다가, 채우기 완료 후 `_fa_restore_scroll(top_px)`로 복원함. `_fa_restore_scroll`은 `update_idletasks`로 새 geometry를 확정하고 `scrollregion`을 `bbox("all")`로 갱신한 뒤, 저장한 픽셀을 새 scrollregion 기준 비율로 `yview_moveto`함. 콘텐츠가 짧아져 그 위치를 유지할 수 없을 땐 `max_top = total - 뷰포트 높이`로 클램프(빈 공간 노출 방지). 순수하게 L 개수만 바뀔 땐 drift 0, 물리적으로 불가능할 때만 최소 클램프.

**Playfair Cipher 탭** (`_pf_` 접두사): 5×5 정사각형 기반 다이그래프 치환 암호. 알고리즘은 `ciphers/playfairCipher.py`(`encryptMessage`/`decryptMessage`/`buildSquare`, `J=I` 병합·25자 `LETTERS`)에 있고 위키피디아 표준 예제와 일치함. 패널은 Mode 토글(Encrypt/Decrypt) + Key 입력란 + **키 정사각형 캔버스**(`_pf_render_square`) + INPUT/OUTPUT 텍스트박스로 구성. Key는 `_pf_key_changed`가 라이브 대문자화하고 숫자 입력 시 경고(무시됨). `_pf_run`이 KeyRelease·모드·키 변경마다 재실행돼 정사각형·출력·상태를 갱신하며, 복호 시 홀수 길이 암호문은 노란 경고와 함께 마지막 글자를 무시함.

INPUT/OUTPUT 아래에 **다이그래프 빈도 차트**(row 8~10)가 있음. Playfair가 2문자 블록 단위로 동작하므로 INPUT을 두 글자씩(`[0:2]`,`[2:4]`,…, 홀수 끝글자는 복호와 동일하게 무시) 묶어 빈도를 실시간 막대그래프로 그림. 카운팅은 `_pf_digraph_counts`(대문자화·알파벳만·`J→I`, `range(0, len-1, 2)` 페어링 → `collections.Counter`), 렌더는 `_pf_render_digraphs`가 담당하며 `_pf_run`/`_pf_clear`에서 `_pf_update_digraphs`로 호출됨. A–Z 26칸 고정인 `_fa_render_bars`와 달리 다이그래프는 최대 625종이라 **등장한 것만 빈도 내림차순(알파벳 tie-break)** 으로 그리고, 캔버스 폭에 안 맞으면 상위 N종만 표시하고 `+N종 생략` 노트를 표기함. y축 %·격자선·최다빈도 초록 강조는 `_fa_render_bars`와 동일 스타일. counts를 캔버스에 stash(`_pf_counts`)해 `<Configure>` 리사이즈 시 다시 그림. 상단 info 라벨(`_pf_dg_info`)에 `N 쌍 · M종` 요약 표시.

**Affine Cipher 탭** (`_af_` 접두사): 알고리즘은 app.py 내 `affine_translate(message, key_a, key_b, mode, symbols, ...)`에 직접 구현(암호 `C=(P·A+B) mod n`, 복호는 `cryptomath.findModInverse(A, n)` 사용). 패널은 Mode 토글 + **Key A·Key B Spinbox 두 개** + 편집 가능한 SYMBOLS 박스(A–Z/a–z/0–9 퀵버튼·대소문자 토글, Caesar·RSA와 공유하는 심볼셋 UI 패턴) + INPUT/OUTPUT으로 구성. **핵심 검증은 Key A와 심볼셋 크기 n의 서로소 조건** — `_af_update_gcd_hint`가 `gcd(A,n)`을 실시간 표시(`✓ coprime` / 빨강 `gcd=k`)하고, 서로소가 아니면 복호 불가라 경고. 추가로 약한 키 경고(A=1은 Caesar와 동일, B=0은 shift 없음, A=1·B=0은 항등)를 상태 라벨에 표시. **Auto Decrypt는 브루트포스**(`_af_hack_start`/`_af_hack_step`): 유효한 `(A,B)` 쌍(gcd(A,n)=1인 모든 A × 모든 B)을 만들어 `self.after(1, ...)`로 30쌍씩 배치 처리하며 `detectEnglish.isEnglish()`가 통과하면 정지. 상태 플래그 `_af_hack_running`/`_af_hack_pairs`/`_af_hack_idx`.

**Simple Sub 탭** (`_ss_` 접두사): A–Z 순열을 키로 쓰는 단순치환. 완전 키는 `simpleSubCipher.ss_encrypt`/`ss_decrypt`, 불완전·무효 키는 app.py의 `_ss_partial_translate`가 best-effort로 처리(미해결 글자는 `_`, 대소문자 보존). 패널의 키 입력은 **26개 Entry 격자**(2행×13열, 평문 A–Z 위에 암호 글자를 입력)로, 각 칸은 자동 대문자화·비문자 거부하고 중복 시 빨강 테두리. `_ss_update_validity`가 순열 유효성(빈칸·중복·누락)을 실시간 라벨로 안내(`✓ valid permutation` / 노랑 경고). **Auto Decrypt는 브루트포스가 아니라 단어 패턴 분석**(`simpleSubHacker.hackSimpleSub`) — 26!이 브루트포스 불가라, 각 암호 단어의 패턴(예 `0.1.2.3.4.1.…`)을 `wordPatterns.py` 사전과 대조해 글자 매핑 후보를 교집합·전파. 해독 후 `decryptWithCipherletterMapping`로 격자를 채우고 `✓ 완전 해독 (26/26)` / `◐ 부분 해독 (k/26)`를 표시.

**Book Cipher 탭** (`_bk_` 접두사): 참조 텍스트(책)의 단어 위치 번호로 암호화. 알고리즘은 `ciphers/bookCipher.py`(`buildLetterIndex`로 `{글자:[1-based 위치]}` 구성, `encryptMessage`/`decryptMessage`). 패널은 Mode 토글 + **REFERENCE TEXT(BOOK) 텍스트박스** + INPUT/OUTPUT + 단어 수 라벨(`_bk_word_count_lbl`). **암호화**: 평문 각 글자 → 그 글자로 시작하는 단어 위치 후보 중 `rng.choice`로 매번 랜덤 선택(→ 같은 평문도 매번 다른 암호문), 공백 런은 `/` 토큰, 비알파벳은 버림, 출력은 공백 구분 숫자+`/`. **복호화**: 숫자 토큰 → 해당 위치 단어의 첫 글자, `/` → 공백, 범위 밖·무효 토큰은 `?`. 책에 없는 글자·인식 불가 토큰은 `_bk_status`에 경고. 책/입력 편집 시 자동 재실행(`_bk_on_book_key`/`_bk_on_input_key`).

**RSA Public-Key 탭** (`_rsa_` 접두사): 공개키 암호·복호 + 인앱 키 생성. 코어는 `ciphers/publicKeyCipher.py`(`getBlocksFromText`·`encryptMessage`=`c=m^e mod n`·`decryptMessage`), 키 생성은 app.py의 `_rsa_generate_keypair(keySize)`가 `primeNum.generateLargePrime`로 소수 `p·q` 생성→`n=pq`·`φ=(p-1)(q-1)`·`e`(gcd(e,φ)=1)·`d=findModInverse(e,φ)` 산출 후 `{p,q,n,phi,e,d,keySize}` 반환. 패널: SYMBOLS 편집 UI(Affine·Caesar와 공유) + **키 생성 섹션**(키 크기 Spinbox 16~2048비트, 기본 256; p·q·n·φ·e·d 6개 읽기전용 표시; Save/Load Key) + Encrypt/Decrypt 섹션(블록 크기 Spinbox·INPUT/OUTPUT) + **블록 변환 파이프라인 박스**(평문블록↔암호블록 정수) + **블록 정수 막대 차트**(`_rsa_render_chart`, n 대비 크기 시각화). **키 생성은 느려서 데몬 스레드 + `queue.Queue` + `after()` 폴링**(`_rsa_poll_gen`)으로 UI 논블록; 오래된 콜백은 `_rsa_gen_token` 카운터로 취소. 메시지→블록 정수는 `blockInt = Σ index(char)·len(SYMBOLS)^pos`, 최대 블록 크기는 `_rsa_compute_max_blocksize`가 키·심볼셋으로 산출·클램프. 암호문 형식은 엄격한 `msgLen_blockSize_c1,c2,…`(복호 시 형식 불일치는 "형식 오류"). 키 미보유 시 "공개키/개인키가 없습니다". 교재 제공 `al_sweigart_pubkey.txt`(1024비트)·`al_sweigart_privkey.txt`를 Load Key로 불러올 수 있음(형식 `keySize,n,e|d`).

**macOS 스크롤 수정**: `_wheel_units()`는 darwin에서 ÷120 정규화를 건너뜀. macOS 트랙패드의 delta 값은 이미 작은 정수이므로, Windows 방식의 120 단위 스텝 계산이 불필요함.

**UI 패턴**: 버튼은 `tk.Button` 대신 `<Button-1>` 바인딩을 사용하는 `tk.Label` 위젯으로 구현되어 있어, 윈도우 포커스와 무관하게 지정한 색상을 유지함. 공통 헬퍼 `_btn()`이 이를 생성함.
