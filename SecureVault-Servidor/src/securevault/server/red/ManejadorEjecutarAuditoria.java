package securevault.server.red;

import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;
import securevault.server.seguridad.ResultadoAuditoriaBitacora;
import securevault.server.seguridad.ServicioBitacora;

/** Verifica la integridad de la cadena de eventos de seguridad. */
public final class ManejadorEjecutarAuditoria implements ManejadorMensaje {

    private static final Logger REGISTRO =
            Logger.getLogger(ManejadorEjecutarAuditoria.class.getName());

    private final ServicioBitacora bitacora;

    public ManejadorEjecutarAuditoria(ServicioBitacora bitacora) {
        this.bitacora = bitacora;
    }

    @Override
    public Mensaje atender(Mensaje peticion) {
        try {
            List<ResultadoAuditoriaBitacora> resultados =
                    bitacora.verificarCadena();
            Map<String, String> campos = new LinkedHashMap<>();
            campos.put("cantidad", Integer.toString(resultados.size()));

            for (int indice = 0; indice < resultados.size(); indice++) {
                ResultadoAuditoriaBitacora resultado =
                        resultados.get(indice);
                String prefijo = "auditoria." + indice + ".";

                campos.put(prefijo + "eventoId",
                        Long.toString(resultado.getEventoId()));
                campos.put(prefijo + "fechaEpochMs",
                        Long.toString(resultado.getFechaEpochMs()));
                campos.put(prefijo + "usuarioId",
                        resultado.getUsuarioId() == null
                                ? ""
                                : Long.toString(resultado.getUsuarioId()));
                campos.put(prefijo + "accion", resultado.getAccion());
                campos.put(prefijo + "estado",
                        resultado.isVerificado()
                                ? "VERIFICADO"
                                : "CORROMPIDO");
                campos.put(prefijo + "detalle", resultado.getDetalle());
            }

            return new Mensaje(TipoMensaje.RESPUESTA_EXITOSA, campos);
        } catch (SQLException | GeneralSecurityException excepcion) {
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo verificar la bitácora.",
                    excepcion);
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }
    }
}
