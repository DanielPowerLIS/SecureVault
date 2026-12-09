package securevault.comun.protocolo;

/**
 * Tipos de mensaje que viajan entre el cliente, el proxy y el servidor central.
 * Cada petición del cliente usa un tipo y el servidor contesta con
 * {@link #RESPUESTA_EXITOSA} o {@link #RESPUESTA_ERROR}.
 */
public enum TipoMensaje {

    /** Primera fase: valida la contraseña y solicita el código por correo. */
    INICIAR_SESION,

    /** Segunda fase: valida el código MFA enviado al correo. */
    VERIFICAR_CODIGO_MFA,

    /** Cierre de sesión y revocación del token. */
    CERRAR_SESION,

    /** Registro de la llave pública del usuario en el servidor. */
    REGISTRAR_LLAVE_PUBLICA,

    /** Registro de una orden firmada por el operador. */
    REGISTRAR_ORDEN,

    /** Consulta de las órdenes que registró el operador. */
    CONSULTAR_ORDENES_PROPIAS,

    /** Consulta de las órdenes pendientes de autorizar. */
    CONSULTAR_ORDENES_PENDIENTES,

    /** Consulta individual del documento y firma de una orden accesible. */
    CONSULTAR_DETALLE_ORDEN,

    SOLICITAR_MFA_DECISION,

    /** Autorización de una orden con MFA y firma del autorizador. */
    AUTORIZAR_ORDEN,

    /** Rechazo de una orden con MFA y firma del autorizador. */
    RECHAZAR_ORDEN,

    /** Consulta de la bitácora de seguridad. */
    CONSULTAR_BITACORA,

    /** Verificación de la cadena SHA-256 de la bitácora. */
    EJECUTAR_AUDITORIA,

    /** Respuesta del servidor a una petición atendida. */
    RESPUESTA_EXITOSA,

    /** Respuesta del servidor con un {@link CodigoError}. */
    RESPUESTA_ERROR
}
