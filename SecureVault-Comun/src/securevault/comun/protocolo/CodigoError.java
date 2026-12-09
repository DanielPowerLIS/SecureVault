package securevault.comun.protocolo;

/**
 * Códigos de error que el servidor envía al cliente en una
 * {@link TipoMensaje#RESPUESTA_ERROR}. El cliente nunca recibe trazas ni
 * mensajes internos, solo uno de estos códigos.
 */
public enum CodigoError {

    /** La trama o el mensaje recibido no tiene un formato válido. */
    MENSAJE_INVALIDO,

    /** El servidor no atiende el tipo de mensaje recibido. */
    TIPO_NO_SOPORTADO,

    /** Las credenciales o el código MFA no son válidos. */
    AUTENTICACION_INVALIDA,

    /** El token falta, no es válido, venció o fue revocado. */
    TOKEN_INVALIDO,

    /** El token es válido, pero el rol no permite la operación. */
    PERMISO_DENEGADO,
    
    LLAVE_PUBLICA_NO_REGISTRADA,
    
    FIRMA_INVALIDA,

    /** Falla inesperada del servidor al atender la petición. */
    ERROR_INTERNO,

    /** La orden no existe o queda fuera del acceso de esta consulta. */
    ORDEN_NO_DISPONIBLE,

    /** No se pudo comprobar el cifrado, hash o firma del detalle almacenado. */
    INTEGRIDAD_ORDEN_INVALIDA
}
