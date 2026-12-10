/**
 *
 * @author daniel
 */
package securevault.server.red;

import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;
import securevault.server.datos.modelo.EventoBitacora;
import securevault.server.datos.repository.BitacoraRepository;
import securevault.server.seguridad.ResultadoAuditoriaBitacora;
import securevault.server.seguridad.ServicioBitacora;

 public final class ManejadorAuditoria implements ManejadorMensaje {

    private static final Logger REGISTRO =
            Logger.getLogger(ManejadorAuditoria.class.getName());

    private final BitacoraRepository repositorio;
    private final ServicioBitacora bitacora;

    public ManejadorAuditoria(
            BitacoraRepository repositorio, ServicioBitacora bitacora) {
        this.repositorio = Objects.requireNonNull(repositorio);
        this.bitacora = Objects.requireNonNull(bitacora);
    }

    @Override
    public Mensaje atender(Mensaje peticion) {
        if (peticion.getTipo() == TipoMensaje.CONSULTAR_BITACORA) {
            return consultarBitacora();
        }
        if (peticion.getTipo() == TipoMensaje.EJECUTAR_AUDITORIA) {
            return ejecutarAuditoria();
        }
        return Mensaje.crearError(CodigoError.TIPO_NO_SOPORTADO);
    }

    private Mensaje consultarBitacora() {
        try {
            List<EventoBitacora> eventos = repositorio.listarEventos();
            Map<String, String> campos = new LinkedHashMap<>();
            campos.put("cantidad", Integer.toString(eventos.size()));
            for (int indice = 0; indice < eventos.size(); indice++) {
                EventoBitacora evento = eventos.get(indice);
                String prefijo = "evento." + indice + ".";
                campos.put(prefijo + "eventoId", Long.toString(evento.getEventoId()));
                campos.put(prefijo + "fechaEpochMs", Long.toString(evento.getFechaEpochMs()));
                campos.put(prefijo + "usuarioId", evento.getUsuarioId() == null
                        ? "" : Long.toString(evento.getUsuarioId()));
                campos.put(prefijo + "accion", evento.getAccion());
                campos.put(prefijo + "resultado", evento.getResultado());
                campos.put(prefijo + "detalle", evento.getDetalle());
            }
            return new Mensaje(TipoMensaje.RESPUESTA_EXITOSA, campos);
        } catch (SQLException excepcion) {
            REGISTRO.log(Level.SEVERE, "No se pudo consultar la bitácora.", excepcion);
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }
    }

    private Mensaje ejecutarAuditoria() {
        try {
            List<ResultadoAuditoriaBitacora> resultados = bitacora.verificarCadena();
            Map<String, String> campos = new LinkedHashMap<>();
            campos.put("cantidad", Integer.toString(resultados.size()));
            for (int indice = 0; indice < resultados.size(); indice++) {
                ResultadoAuditoriaBitacora resultado = resultados.get(indice);
                String prefijo = "auditoria." + indice + ".";
                campos.put(prefijo + "eventoId", Long.toString(resultado.getEventoId()));
                campos.put(prefijo + "fechaEpochMs", Long.toString(resultado.getFechaEpochMs()));
                campos.put(prefijo + "usuarioId", resultado.getUsuarioId() == null
                        ? "" : Long.toString(resultado.getUsuarioId()));
                campos.put(prefijo + "accion", resultado.getAccion());
                campos.put(prefijo + "estado", resultado.isVerificado()
                        ? "VERIFICADO" : "CORROMPIDO");
                campos.put(prefijo + "detalle", resultado.getDetalle());
            }
            return new Mensaje(TipoMensaje.RESPUESTA_EXITOSA, campos);
        } catch (SQLException | GeneralSecurityException excepcion) {
            REGISTRO.log(Level.SEVERE, "No se pudo verificar la bitácora.", excepcion);
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }
    }
}
