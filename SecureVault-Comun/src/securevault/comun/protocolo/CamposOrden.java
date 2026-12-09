package securevault.comun.protocolo;

/**
 *
 * @author adair
 */
public final class CamposOrden {

    public static final int MAXIMO_DOCUMENTOS_ORDEN = 5;

    public static final String CAMPO_ORDEN_ID = "ordenId";
    public static final String CAMPO_SOLICITANTE_ID = "solicitanteId";
    public static final String CAMPO_AUTORIZADOR_ID = "autorizadorId";
    public static final String CAMPO_MONTO = "monto";
    public static final String CAMPO_BENEFICIARIO = "beneficiario";
    public static final String CAMPO_DESCRIPCION = "descripcion";
    public static final String CAMPO_ESTADO = "estado";
    public static final String CAMPO_FIRMA_SOLICITANTE = "firmaSolicitante";
    public static final String CAMPO_FIRMA_AUTORIZADOR = "firmaAutorizador";
    public static final String CAMPO_MOTIVO_DECISION = "motivoDecision";

    public static final String CAMPO_DOCUMENTO_NOMBRE = "documentoNombre";
    public static final String CAMPO_DOCUMENTO_TIPO_MIME = "documentoTipoMime";
    public static final String CAMPO_DOCUMENTO_CONTENIDO = "documentoContenido";
    public static final String CAMPO_DOCUMENTO_HASH = "documentoHash";
    public static final String CAMPO_DOCUMENTOS_CANTIDAD = "documentosCantidad";

    public static final String CAMPO_LLAVE_PUBLICA = "llavePublica";

    public static final String CAMPO_FOLIO_POSTERIOR = "folioPosterior";
    public static final String CAMPO_LIMITE = "limite";
    public static final String CAMPO_CANTIDAD = "cantidad";
    public static final String CAMPO_SIGUIENTE_FOLIO = "siguienteFolio";
    public static final String CAMPO_FECHA_CREACION_EPOCH_MS = "fechaCreacionEpochMs";

    public static String prefijoOrden(int indice) {
        if (indice < 0) {
            throw new IllegalArgumentException("El índice de la orden no puede ser negativo.");
        }
        return "orden." + indice + ".";
    }

    public static String prefijoDocumento(int indice) {
        if (indice < 0 || indice >= MAXIMO_DOCUMENTOS_ORDEN) {
            throw new IllegalArgumentException(
                    "El índice del documento está fuera de rango.");
        }
        return "documento." + indice + ".";
    }

    public static String campoDocumentoNombre(int indice) {
        return prefijoDocumento(indice) + "nombre";
    }

    public static String campoDocumentoTipoMime(int indice) {
        return prefijoDocumento(indice) + "tipoMime";
    }

    public static String campoDocumentoContenido(int indice) {
        return prefijoDocumento(indice) + "contenido";
    }

    public static String campoDocumentoHash(int indice) {
        return prefijoDocumento(indice) + "hash";
    }

    private CamposOrden() {
    }
}
