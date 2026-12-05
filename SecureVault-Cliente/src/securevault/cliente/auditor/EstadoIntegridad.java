package securevault.cliente.auditor;

/**
 *
 * @author Gabriel Hernández Martínez
 */
public enum EstadoIntegridad {

    /** Todavía no se audita. */
    SIN_AUDITAR,

    /** Su hash coincide con la cadena. */
    VERIFICADO,

    /** Su hash no coincide. */
    CORROMPIDO
}
