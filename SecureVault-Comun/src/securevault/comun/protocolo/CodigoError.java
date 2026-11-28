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

    /** Falla inesperada del servidor al atender la petición. */
    ERROR_INTERNO
}
