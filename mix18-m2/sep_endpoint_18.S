.text
.p2align 2
.set SERVICE_COUNT, 5
// sep_endpoint_18 — tvOS 18.6 (22M84, Darwin 24.6) SEP fix, port de sep_endpoint.S 16.6 (20M73).
// Deltas 18 (tous byte-ancrés, cf RAPPORT-M2 §sep) :
//  * SKS champs -0x10 : input 0x138 / output 0x140 / endpoint 0x148 / reply 0x150
//    (SKS_INIT 0x6600ccc : ldr x0,[x0,#0x148] @0x6600ce8 ; setup str [x19,#0x138]
//    @0x66258f0, [x19,#0x140] @0x6625934, reply x19+0x150 @0x66257b8).
//  * vtable manager (base statique 0x6eae728, destructeurs 0x65d7cc8/ccc en 0/8) :
//    endpoint 0x550 (fn 0x65da2f8 : 5 args, cmp w3,#0x20 ; chemin natif complet
//    0x65c25ec→[mgr+0x90]+0x550 @0x65c2610), allocate 0x558 (thunk 0x660bb50 :
//    mul x2,x9,x8 ; w1=0 ; w3=0x1000), register 0x490 (SKS_SETUP 0x6625880 :
//    hérité IOService, (mgr,client)), workloop 0x378 (getter 0x660bd4c),
//    add 0xa0 / start 0xb0 / input 0x100 / output 0x108 (SKS_SETUP 0x6625894..0x6625920).
//  * manager : wake byte 0x199 (16.6 : 0x170 ; natif 0x65dace8 + filtre 0x65d8b50),
//    transport 0x88 inchangé, état 0xdc (16.6 : 0xd4 ; filtre 18 lit [x19,#0xdc]
//    @0x65d8bec), page_size 0x1ac (16.6 : 0x184 ; natif 0x65c2678 ldr [x0,#0x1ac],
//    cmp #0 → buffers 0x4000/0x1000 @0x65c2680).
//  * blocs d'échec natifs 18 (noreturn via panic GOT 0x662d394) : input-alloc 0x662597c
//    (auto-contenu), input-bind 0x66259b4 (mov x28,x0 ; release [x27] vtable 0x28 ;
//    log 0xb9e errno), output-alloc 0x6625998 (auto-contenu), output-bind 0x66259e8
//    (release [x23] vtable 0x28 ; log 0xbae). La cave fournit x27/x23/x0.
//  * WAKE : la fonction wake native 18 (0x65dac88, entrée ; log 0x82090019) est
//    MORTE dans 22M84 — zéro référence (ptr/bl/chaîne) dans tout le binaire,
//    assert_wait (0x65f8ad8) et thread_block (0x65f8dcc) n'ont qu'ELLE comme
//    caller ; idem 22H390. Le wait 18 est asynchrone (callback 0x6600db0 +
//    chaîne fn-ptr outlinée). La cave wake ci-dessous est donc du CODE DE
//    RÉFÉRENCE dormant — PAS de hook wake en M2 (décision documentée M1→M2).
//  * IRQ : le filtre natif 18 pose déjà le wake byte sur messages décodés
//    0x15/0xf sans erreur (0x65d8bb8..0x65d8bd8) + thread_wakeup. La cave
//    pré-filtre ci-dessous est GARDÉE DORMANTE elle aussi (valeur d'état
//    « waiting » 18 non re-dérivée ; 16.6 utilisait ==8).
//  * services : publication 16 non portée en hook (18 = registry lazy par
//    getters fourcc 0x65d9160 ('arts' vérifié) / 0x65d91e0, factory 3-args
//    0x65d9398) — table et publisher conservés pour M3.
.globl _sks_init
_sks_init:
    sub sp, sp, #0x40
    stp x22, x21, [sp, #0x10]
    stp x20, x19, [sp, #0x20]
    stp x29, x30, [sp, #0x30]
    add x29, sp, #0x30
    mov x19, x0
    ldr x0, [x19, #SKS_ENDPOINT]
    cbnz x0, .Linit_return
    adr x0, .Lsks_start_message
    bl .Lsep_log
    mov x0, x19
.globl _sks_enabled
_sks_enabled:
    nop
    tbz w0, #0, .Linit_missing
    mov x0, x19
.globl _sks_manager
_sks_manager:
    nop
    cbz x0, .Linit_missing
    mov x20, x0
    // Même callback/réponse que le client natif 15 : endpoint 0x12, reply à sks->reply.
.globl _sks_callback
_sks_callback:
    nop
    nop
    mov x2, x8
    mov x0, x20
    mov x1, x19
    mov w3, #0x12
    add x4, x19, #SKS_REPLY
    ldr x8, [x20]
    ldr x8, [x8, #MANAGER_ENDPOINT]
    blr x8
    cbz x0, .Linit_missing
    mov x21, x0
    ldr x8, [x20]
    ldr x8, [x8, #MANAGER_REGISTER]
    mov x0, x20
    mov x1, x19
    blr x8
    ldr x8, [x19]
    ldr x8, [x8, #SKS_WORKLOOP]
    mov x0, x19
    blr x8
    ldr x8, [x0]
    ldr x8, [x8, #WORKLOOP_ADD]
    mov x1, x21
    blr x8
    ldr x8, [x21]
    ldr x8, [x8, #ENDPOINT_START]
    mov x0, x21
    blr x8
    ldr x8, [x19, #SKS_INPUT]
    cbnz x8, .Linit_output
    adr x0, .Lsks_input_message
    bl .Lsep_log
    ldr x8, [x20]
    ldr x8, [x8, #MANAGER_ALLOCATE]
    mov x0, x20
    mov w1, #0
    mov w2, #0x4000
    mov w3, #0x1000
    blr x8
    cbz x0, .Linput_alloc_failed
    mov x22, x0
    ldr x8, [x21]
    ldr x8, [x8, #ENDPOINT_INPUT]
    mov x0, x21
    mov x1, x22
    blr x8
    cbnz w0, .Linput_bind_failed
    str x22, [x19, #SKS_INPUT]
.Linit_output:
    ldr x8, [x19, #SKS_OUTPUT]
    cbnz x8, .Linit_finish
    adr x0, .Lsks_output_message
    bl .Lsep_log
    ldr x8, [x20]
    ldr x8, [x8, #MANAGER_ALLOCATE]
    mov x0, x20
    mov w1, #0
    mov w2, #0x4000
    mov w3, #0x1000
    blr x8
    cbz x0, .Loutput_alloc_failed
    mov x20, x0
    ldr x8, [x21]
    ldr x8, [x8, #ENDPOINT_OUTPUT]
    mov x0, x21
    mov x1, x20
    blr x8
    cbnz w0, .Loutput_bind_failed
    str x20, [x19, #SKS_OUTPUT]
.Linit_finish:
    str x21, [x19, #SKS_ENDPOINT]
    adr x0, .Lsks_protocol_message
    bl .Lsep_log
    mov x0, x19
.globl _sks_protocol
_sks_protocol:
    nop
    adr x0, .Lsks_ready_message
    bl .Lsep_log
.Linit_missing:
    ldr x0, [x19, #SKS_ENDPOINT]
.Linit_return:
    ldp x29, x30, [sp, #0x30]
    ldp x20, x19, [sp, #0x20]
    ldp x22, x21, [sp, #0x10]
    add sp, sp, #0x40
    ret
.Linput_alloc_failed:
.globl _sks_input_alloc_failed
_sks_input_alloc_failed:
    nop                 // bl 0x662597c (log id 0xb99 + panic GOT 0x662d394, noreturn)
.Linput_bind_failed:
    mov x27, x22        // x27 = buffer (0x66259b4: mov x28,x0 puis release [x27] vtable 0x28)
.globl _sks_input_bind_failed
_sks_input_bind_failed:
    nop                 // bl 0x66259b4 (release buf, log 0xb9e errno, panic)
.Loutput_alloc_failed:
.globl _sks_output_alloc_failed
_sks_output_alloc_failed:
    nop                 // bl 0x6625998 (log id 0xba8 + panic, noreturn)
.Loutput_bind_failed:
    mov x23, x20        // x23 = buffer de sortie (0x66259e8 release [x23] vtable 0x28)
.globl _sks_output_bind_failed
_sks_output_bind_failed:
    nop                 // bl 0x66259e8 (release buffer, log 0xbae, panic)

// N56/n61 : réveil par interruption mailbox. CODE DE RÉFÉRENCE DORMANT en 18 :
// la wake native (0x65dac88) est morte (zéro référence binaire) et le flux 18
// est asynchrone — cf en-tête. Les offsets transport MMIO (+0x100), status
// (+0x1008), send (+0x1010) sont vérifiés 18 (0x656829c/0x69ee6f8/0x65682a0) ;
// le natif 18 poke le mailbox via le slot vtable transport 0x590 (2 appels,
// 0x65dad08..0x65dad44) et assert avec w2=5 (16.6 : w2=1 — sémantique validée
// matériellement par le port 16, gardée).
.p2align 2
.globl _sep_legacy_wake
_sep_legacy_wake:
    sub sp, sp, #0x40
    stp x22, x21, [sp, #0x10]
    stp x20, x19, [sp, #0x20]
    stp x29, x30, [sp, #0x30]
    add x29, sp, #0x30
    mov x19, x0
    ldr x21, [x0, #MANAGER_TRANSPORT]
    add x20, x0, #MANAGER_WAKE
    mov w22, #0
    adr x0, .Lwake_start_message
    bl .Lsep_log
.Lwake_wait:
    stlrb wzr, [x20]
    mov x0, x20
    mov w1, #0
    mov w2, #1
    mov w3, #0x4240
    movk w3, #0xf, lsl #16
.globl _sep_assert_wait
_sep_assert_wait:
    nop
    mov w19, #2
.Lwake_write:
    ldr x9, [x21, #TRANSPORT_MMIO]
    ldr w8, [x9, #MAILBOX_STATUS]
    tbnz w8, #16, .Lwake_next
    str xzr, [x9, #MAILBOX_SEND]
.Lwake_next:
    subs w19, w19, #1
    b.ne .Lwake_write
    mov x0, #0
.globl _sep_thread_block
_sep_thread_block:
    nop
    ldarb w8, [x20]
    cbnz w8, .Lwake_success
    add w22, w22, #1
    cmp w22, #1000
    b.lo .Lwake_wait
    mov w0, #0x2d6
    movk w0, #0xe000, lsl #16
    b .Lwake_return
.Lwake_success:
    mov w0, #0
.Lwake_return:
    mov x19, x0
    stp x19, x22, [sp]
    adr x0, .Lwake_return_message
    bl .Lsep_log
    mov x0, x19
    ldp x29, x30, [sp, #0x30]
    ldp x20, x19, [sp, #0x20]
    ldp x22, x21, [sp, #0x10]
    add sp, sp, #0x40
    ret

// Filtre IRQ préemptif 18 — DORMANT en M2 (pas de hook irq) : le filtre natif 18
// pose déjà le wake byte (messages 0x15/0xf sans erreur). Hook théorique :
// 0x65d8ae8 (`mov x19,x0` mid-flot, répliqué) ; resume 0x65d8aec = instr native
// suivante. État manager 0xdc (16.6 : 0xd4) ; la valeur « waiting » 18 n'est PAS
// re-dérivée (cmp #8 = valeur 16.6 ; le natif 18 compare #4 sur un autre chemin,
// 0x65d8bf0) — à qualifier sur matériel en M3 avant tout hook.
.p2align 2
.globl _sep_legacy_irq
_sep_legacy_irq:
    mov x19, x0
    ldr w8, [x0, #MANAGER_STATE]
    cmp w8, #8
    b.ne .Lirq_resume
    add x0, x0, #MANAGER_WAKE
    mov w9, #1
.Lirq_set:
    ldaxrb w8, [x0]
    cbnz w8, .Lirq_set_done
    stlxrb w8, w9, [x0]
    cbnz w8, .Lirq_set
    mov x1, #0
    mov x2, #0
.globl _sep_thread_wakeup
_sep_thread_wakeup:
    nop
    b .Lirq_resume
.Lirq_set_done:
    clrex
.Lirq_resume:
    mov x0, x19
.globl _sep_irq_resume
_sep_irq_resume:
    nop

// Publication fixe des 5 services SEP 12 (conservée du 16 pour qualification M3 ;
// AUCUN hook natif 18 — l'AppleSEPManager 18 publie via getters lazy par fourcc).
.p2align 2
.globl _sep_legacy_services
_sep_legacy_services:
    sub sp, sp, #0x30
    stp x20, x21, [sp, #0x10]
    stp x29, x30, [sp, #0x20]
    add x29, sp, #0x20
    ldr w8, [x19, #MANAGER_PAGE_SIZE]
    str x8, [sp]
    adr x0, .Lservices_begin_message
    bl .Lsep_log
    ldr w8, [x19, #MANAGER_PAGE_SIZE]
    adr x20, .Lservices_4k
    adr x9, .Lservices_16k
    cmp w8, #0
    csel x20, x20, x9, eq
.globl _sep_service_count
_sep_service_count:
    add x21, x20, #(SERVICE_COUNT * 12)
.Lservice_publish:
    mov x0, x20
    mov x1, x19
.globl _sep_service_factory
_sep_service_factory:
    nop
    ldr w9, [x20]
    stp x0, x9, [sp]
    adr x0, .Lservices_made_message
    bl .Lsep_log
    add x20, x20, #12
    cmp x20, x21
    b.ne .Lservice_publish
    ldp x29, x30, [sp, #0x20]
    ldp x20, x21, [sp, #0x10]
    add sp, sp, #0x30
    str x23, [sp]
.globl _sep_services_resume
_sep_services_resume:
    nop

.p2align 2
.globl _services_4k
.Lservices_4k:
_services_4k:
    .long 0x6c6f6720
    .byte 1, 0, 0, 0, 4
    .space 3
    .long 0x61727472
    .byte 3, 4, 4, 4, 4
    .space 3
    .long 0x61727473
    .byte 2, 4, 4, 4, 4
    .space 3
    // credential : endpoint 10, buffers 0x1000.
    .long 0x73637264
    .byte 10, 1, 1, 1, 1
    .space 3
    // AppleSSE : endpoint 12, un buffer 0x1000 par direction.
    .long 0x73736520
    .byte 12, 1, 1, 1, 1
    .space 3
    // SBIO réservé — hors SERVICE_COUNT.
    .long 0x7362696f
    .byte 8, 0, 0x4b, 0, 0x4b
    .space 3
.globl _services_16k
.Lservices_16k:
_services_16k:
    .long 0x6c6f6720
    .byte 1, 0, 0, 0, 1
    .space 3
    .long 0x61727472
    .byte 3, 1, 1, 1, 1
    .space 3
    .long 0x61727473
    .byte 2, 1, 1, 1, 1
    .space 3
    .long 0x73637264
    .byte 10, 1, 1, 1, 1
    .space 3
    .long 0x73736520
    .byte 12, 1, 1, 1, 1
    .space 3
    .long 0x7362696f
    .byte 8, 0, 0x13, 0, 0x13
    .space 3

// Logs dans le thread appelant ; le hook IRQ reste sans console.
.p2align 2
.Lsep_log:
.globl _sep_stage_log
_sep_stage_log:
    nop
.Lservices_begin_message:
    .asciz "SEP services begin pagesize=%#lx\n"
.Lservices_made_message:
    .asciz "SEP service made=%#lx tag=%#lx\n"
.Lsks_start_message:
    .asciz "SKS fixed init\n"
.Lsks_input_message:
    .asciz "SKS bind input\n"
.Lsks_output_message:
    .asciz "SKS bind output\n"
.Lsks_protocol_message:
    .asciz "SKS protocol begin\n"
.Lsks_ready_message:
    .asciz "SKS protocol returned\n"
.Lwake_start_message:
    .asciz "SEP legacy wake begin\n"
.Lwake_return_message:
    .asciz "SEP legacy wake result=%#lx retries=%lu\n"
