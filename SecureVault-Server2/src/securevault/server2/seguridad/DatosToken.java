/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.seguridad;

/**
 *
 * @author endri
 */
public final class DatosToken {
    
    //Por favor explíca que es cada valor
    private int idUsuario;
    private String username;
    private String rol;
    private String jti;
    private long exp;

    public DatosToken() {
    }

    public DatosToken(int idUsuario, String username, String rol, String jti, long exp) {
        this.idUsuario = idUsuario;
        this.username = username;
        this.rol = rol;
        this.jti = jti;
        this.exp = exp;
    }

    public int getIdUsuario() {
        return idUsuario;
    }

    public String getUsername() {
        return username;
    }

    public String getRol() {
        return rol;
    }

    public String getJti() {
        return jti;
    }

    public long getExp() {
        return exp;
    }
    
    
}
