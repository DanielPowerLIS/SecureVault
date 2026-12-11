package securevault.cliente.operador;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import securevault.cliente.red.ConexionServidor;
import securevault.cliente.seguridad.SesionUsuario;
import securevault.comun.dominio.Beneficiario;
import securevault.comun.dominio.Descripcion;
import securevault.comun.dominio.EstadoOrden;
import securevault.comun.dominio.Folio;
import securevault.comun.dominio.Monto;
import securevault.comun.dominio.ResumenOrden;
import securevault.comun.dominio.UsuarioId;
import securevault.comun.protocolo.CamposOrden;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;

/**
 *
 * @author adair
 */
public final class ServicioConsultaOrdenes {

    private static final int CAMPOS_POR_ORDEN = 8;

    private final ConexionServidor conexion;

    public ServicioConsultaOrdenes(ConexionServidor conexion) {
        this.conexion = Objects.requireNonNull(
                conexion, "La conexión con el servidor es obligatoria.");
    }

    public PaginaOrdenes consultarPropias(
            SesionUsuario sesion, long folioPosterior, int limite) throws IOException {
        return consultar(sesion, folioPosterior, limite, false);
    }

    public PaginaOrdenes consultarPendientes(
            SesionUsuario sesion, long folioPosterior, int limite) throws IOException {
        return consultar(sesion, folioPosterior, limite, true);
    }

    private PaginaOrdenes consultar(SesionUsuario sesion, long folioPosterior,
            int limite, boolean soloPendientes) throws IOException {
        Objects.requireNonNull(sesion, "La sesión es obligatoria.");
        String rolPermitido = soloPendientes ? "AUTORIZADOR" : "OPERADOR";
        if (!rolPermitido.equals(sesion.getRol().getCodigoRol())) {
            throw new IllegalArgumentException("La sesión no permite realizar esta consulta de órdenes.");
        }
        if (sesion.haExpirado()) {
            throw new IllegalStateException("La sesión venció. Inicia sesión de nuevo.");
        }
        if (folioPosterior < 0 || limite < 1 || limite > PaginaOrdenes.MAXIMO_ORDENES) {
            throw new IllegalArgumentException(
                    "La consulta requiere un cursor no negativo y entre 1 y 8 órdenes.");
        }

        Map<String, String> campos = new LinkedHashMap<>();
        campos.put(Mensaje.CAMPO_TOKEN, sesion.getTokenSesion());
        campos.put(CamposOrden.CAMPO_FOLIO_POSTERIOR, Long.toString(folioPosterior));
        campos.put(CamposOrden.CAMPO_LIMITE, Integer.toString(limite));
        Mensaje respuesta = conexion.enviar(new Mensaje(
                soloPendientes ? TipoMensaje.CONSULTAR_ORDENES_PENDIENTES
                        : TipoMensaje.CONSULTAR_ORDENES_PROPIAS, campos));
        if (respuesta == null) {
            throw new IOException("No se recibió una respuesta de la consulta.");
        }

        try {
            if (respuesta.esError()) {
                if (!respuesta.getCampos().keySet().equals(Collections.singleton(Mensaje.CAMPO_CODIGO_ERROR))) {
                    throw new IOException("La respuesta de error de la consulta no es válida.");
                }
                CodigoError codigo = CodigoError.valueOf(leerCampo(
                        respuesta, Mensaje.CAMPO_CODIGO_ERROR));
                throw new ExcepcionConsultaOrdenes(codigo);
            }
            if (respuesta.getTipo() != TipoMensaje.RESPUESTA_EXITOSA) {
                throw new IOException("El servidor devolvió un tipo de respuesta inesperado.");
            }
            long cantidad = leerNumero(respuesta, CamposOrden.CAMPO_CANTIDAD);
            long siguienteFolio = leerNumero(respuesta, CamposOrden.CAMPO_SIGUIENTE_FOLIO);
            if (cantidad > limite || respuesta.getCampos().size() != 2 + cantidad * CAMPOS_POR_ORDEN) {
                throw new IOException("La cantidad de órdenes recibida no es válida.");
            }

            List<ResumenOrden> ordenes = new ArrayList<>();
            for (int indice = 0; indice < (int) cantidad; indice++) {
                String prefijo = CamposOrden.prefijoOrden(indice);
                UsuarioId solicitante = new UsuarioId(leerNumero(
                        respuesta, prefijo + CamposOrden.CAMPO_SOLICITANTE_ID));
                boolean esPropia = solicitante.getIdentificadorUsuario()
                        == sesion.getUsuarioId().getIdentificadorUsuario();
                if (soloPendientes ? esPropia : !esPropia) {
                    throw new IOException("La respuesta de órdenes no coincide con la consulta permitida.");
                }
                EstadoOrden estado = EstadoOrden.valueOf(leerCampo(
                        respuesta, prefijo + CamposOrden.CAMPO_ESTADO));
                if (soloPendientes && estado != EstadoOrden.PENDIENTE) {
                    throw new IOException("La respuesta incluye una orden que ya no está pendiente.");
                }
                ordenes.add(new ResumenOrden(
                        new Folio(leerNumero(respuesta, prefijo + CamposOrden.CAMPO_ORDEN_ID)),
                        solicitante,
                        leerCampo(respuesta, prefijo + CamposOrden.CAMPO_NOMBRE_SOLICITANTE),
                        new Monto(leerCampo(respuesta, prefijo + CamposOrden.CAMPO_MONTO)),
                        new Beneficiario(leerCampo(
                                respuesta, prefijo + CamposOrden.CAMPO_BENEFICIARIO)),
                        new Descripcion(leerCampo(
                                respuesta, prefijo + CamposOrden.CAMPO_DESCRIPCION)),
                        estado,
                        leerNumero(respuesta, prefijo + CamposOrden.CAMPO_FECHA_CREACION_EPOCH_MS)));
            }
            PaginaOrdenes pagina = new PaginaOrdenes(ordenes, folioPosterior, limite);
            if (siguienteFolio != pagina.getSiguienteFolio()) {
                throw new IOException("El cursor recibido no coincide con las órdenes de la página.");
            }
            return pagina;
        } catch (IllegalArgumentException excepcion) {
            throw new IOException("La respuesta de órdenes contiene datos inválidos.", excepcion);
        }
    }

    private static String leerCampo(Mensaje respuesta, String nombreCampo) throws IOException {
        String contenidoCampo = respuesta.getCampo(nombreCampo);
        if (contenidoCampo == null) {
            throw new IOException("La respuesta de órdenes está incompleta.");
        }
        return contenidoCampo;
    }

    private static long leerNumero(Mensaje respuesta, String nombreCampo) throws IOException {
        String numeroTexto = leerCampo(respuesta, nombreCampo);
        if (!numeroTexto.matches("[0-9]{1,19}")) {
            throw new IOException("La respuesta de órdenes contiene un número inválido.");
        }
        return Long.parseLong(numeroTexto);
    }
}
